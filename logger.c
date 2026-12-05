#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <limits.h>

#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

// locations of logs, checkpoints, keys, and sockets
#define LOG "logs/events.log"
#define CP "checkpoints/checkpoint.dat"
#define KEY "checkpoints/secret.key"
#define SOCK "logs/logger.sock"
#define LOCK "logs/logger.lock"
#define ZERO "0000000000000000000000000000000000000000000000000000000000000000"

// CHANGED CODE: save log entries & checkpoint every 100 events or 1 second
#define BATCH_SIZE 100
#define FLUSH_MS 1000
#define EVIDENCE "logs/evidence"

static volatile sig_atomic_t running = 1;

// CHANGED CODE: keep the latest log information in memory
// this avoids rereading the entire log for each event!!
struct log_state {
    FILE *file;
    long seq;
    char prev[65];
    unsigned int pending;
    long long deadline;
};

// Stop the daemon
static void stop(int s) {
    (void)s;
    running = 0;
}

// CHANGED CODE: track when the next batch of pending logs should be saved
// use monotonic clock to avoid issues with system time changes
static long long monotonic_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);

    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

// make sure all data is written in case of partial writes or interruptions
static int write_all(int fd, const void *data, size_t len) {
    const char *p = data;

    while (len > 0) {
        ssize_t n = write(fd, p, len);

        if (n < 0 && errno == EINTR)
            continue;

        if (n <= 0)
            return 0;

        p += n;
        len -= (size_t)n;
    }

    return 1;
}

// save directory changes to disk
// ensures that the log and checkpoint files are saved if system crashes
static int sync_dir(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);

    if (fd < 0)
        return 0;

    int ok = fsync(fd) == 0;
    close(fd);

    return ok;
}

// CHANGED CODE: save a read only copy of the tampered log
static void preserve_log(void) {
    int in = open(LOG, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

    if (in < 0) {
        perror("Evidence source unavailable");
        return;
    }

    struct stat st;

    if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(in);
        return;
    }

    // store tampered log copies in separate directory 
    if (mkdir(EVIDENCE, 0700) != 0 && errno != EEXIST) {
        perror("Evidence directory");
        close(in);
        return;
    }

    // avoid overwriting previous backups
    // ensures every tampered log gets its own backup file
    char path[] = EVIDENCE "/tampered_XXXXXX";
    int out = mkstemp(path);

    if (out < 0) {
        perror("Evidence copy");
        close(in);
        return;
    }

    // copy the original altered data to the backup file
    char buffer[8192];
    int ok = 1;

    while (1) {
        ssize_t n = read(in, buffer, sizeof(buffer));

        if (n < 0 && errno == EINTR)
            continue;

        if (n == 0)
            break;

        if (n < 0 || !write_all(out, buffer, (size_t)n)) {
            ok = 0;
            break;
        }
    }

    close(in);

    // makes the evidence copy read only --> prevents further tampering
    if (fchmod(out, 0400) != 0)
        ok = 0;

    // save evidence to disk
    if (fsync(out) != 0)
        ok = 0;

    if (close(out) != 0)
        ok = 0;

    if (!sync_dir(EVIDENCE))
        ok = 0;

    if (ok) {
        printf("Evidence preserved: %s\n", path);
    } else {
        fprintf(stderr, "WARNING: evidence copy may not be fully preserved: %s\n", path);
    }
}

// make hashes readable by converting to hex
static void hex(const unsigned char *in, size_t n, char *out) {
    for (size_t i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", in[i]);

    out[2 * n] = '\0';
}

// create SHA-256 hash of event data
static void sha(const char *s, char out[65]) {
    unsigned char h[32];

    SHA256((const unsigned char *)s, strlen(s), h);
    hex(h, 32, out);
}

// read or create the key used for checkpoints
// purpse of key is to generate/verify HMAC signature of each checkpoint
static int keyread(unsigned char k[32], int create) {
    int fd = open(KEY, O_RDONLY | O_NOFOLLOW);

    if (fd < 0 && errno == ENOENT && create) {
        unsigned char tmp[32];

        if (RAND_bytes(tmp, 32) != 1)
            return 0;

        fd = open(KEY, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);

        if (fd < 0)
            return 0;

        int ok = write(fd, tmp, 32) == 32 && fsync(fd) == 0;

        close(fd);

        if (!ok)
            return 0;

        fd = open(KEY, O_RDONLY | O_NOFOLLOW);
    }

    if (fd < 0)
        return 0;

    // check the key's size, owner, and permissions before authenticating checkpoints
    struct stat st;

    int ok = fstat(fd, &st) == 0 &&
             S_ISREG(st.st_mode) &&
             st.st_uid == geteuid() &&
             (st.st_mode & 077) == 0 &&
             st.st_size == 32 &&
             read(fd, k, 32) == 32;

    close(fd);

    return ok;
}

// autheticate a checkpoint using HMAC-SHA256 with secret key
static int mac(const char *s, const unsigned char key[32], char out[65]) {
    unsigned char h[EVP_MAX_MD_SIZE];
    unsigned int n = 0;

    if (!HMAC(EVP_sha256(), key, 32,
              (const unsigned char *)s, strlen(s), h, &n) || n != 32)
        return 0;

    hex(h, 32, out);

    return 1;
}

// save the latest sequence and hash every time a batch of events is written to disk
static int checkpoint(long seq, const char hash[65]) {
    unsigned char key[32];
    char data[256], sig[65];

    if (!keyread(key, 1))
        return 0;

    snprintf(data, sizeof(data), "%ld|%s", seq, hash);

    if (!mac(data, key, sig))
        return 0;

    int fd = open(CP ".tmp", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);

    if (fd < 0)
        return 0;

    char line[400];
    int n = snprintf(line, sizeof(line), "%s|%s\n", data, sig);

    int ok = write(fd, line, n) == n && fsync(fd) == 0;

    close(fd);

    if (!ok || rename(CP ".tmp", CP) != 0)
        return 0;

    // CHANGED CODE: sync checkpoint directory & file to preserve data during a crash
    return sync_dir("checkpoints");
}

// checks checkpoint file for valid sequence and hash
static int readcp(long *seq, char hash[65]) {
    FILE *f = fopen(CP, "r");

    if (!f)
        return 0;

    char line[512], sig[65], extra;
    char data[256], expected[65];

    int ok = fgets(line, sizeof(line), f) != NULL;

    fclose(f);

    if (!ok ||
        sscanf(line, "%ld|%64[0-9a-f]|%64[0-9a-f]%c",
               seq, hash, sig, &extra) != 4 ||
        extra != '\n' ||
        *seq < 1 ||
        strlen(hash) != 64 ||
        strlen(sig) != 64)
        return 0;

    unsigned char key[32];

    if (!keyread(key, 0))
        return 0;

    snprintf(data, sizeof(data), "%ld|%s", *seq, hash);

    return mac(data, key, expected) &&
           CRYPTO_memcmp(sig, expected, 64) == 0;
}

// CHANGED CODE: verify logs, load the latest state, and preserve altered logs
static int verify(struct log_state *state) {
    long cpseq, seq = 0, n;

    char cphash[65], prev[65] = ZERO;
    char seen[65] = "";

    // increases buffer size for kernel timestamps and additional syscall data (like dletions and renames)
    char line[4096], body[4096];
    char stored[65], calc[65];

    if (!readcp(&cpseq, cphash)) {

        // save evidence before reporting the error
        preserve_log();

        puts("FAIL: checkpoint missing or invalid");
        return 1;
    }

    FILE *f = fopen(LOG, "r");

    if (!f) {
        puts("FAIL: log missing");
        return 1;
    }

    // check the sequence and hash chain of each log entry
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);

        if (!len || line[len - 1] != '\n')
            goto corrupt;

        char *last = strrchr(line, '|');

        if (!last || strlen(last + 1) != 65)
            goto corrupt;

        memcpy(stored, last + 1, 64);
        stored[64] = '\0';

        for (int i = 0; i < 64; i++) {
            if (!strchr("0123456789abcdef", stored[i]))
                goto corrupt;
        }

        *last = '\0';

        snprintf(body, sizeof(body), "%s", line);

        char *previous = strrchr(body, '|');

        if (!previous ||
            strlen(previous + 1) != 64 ||
            strcmp(previous + 1, prev) != 0)
            goto corrupt;

        if (seq == LONG_MAX ||
            sscanf(body, "%ld|", &n) != 1 ||
            n != seq + 1)
            goto corrupt;

        sha(body, calc);

        if (strcmp(calc, stored) != 0)
            goto corrupt;

        seq = n;
        strcpy(prev, stored);

        if (seq == cpseq)
            strcpy(seen, stored);
    }

    if (ferror(f))
        goto corrupt;

    fclose(f);

    // detect missing or altered entries by comparing log with authenticated checkpoint
    if (seq != cpseq || strcmp(seen, cphash) != 0) {

        // keep copy of the suspicious log
        preserve_log();

        printf("FAIL: checkpoint mismatch or log truncation "
               "(checkpoint sequence %ld, log sequence %ld)\n",
               cpseq, seq);

        return 1;
    }

    // store verified sequence and hash in memory
    if (state != NULL) {
        state->seq = seq;
        strcpy(state->prev, prev);
    }

    printf("PASS: log hash chain and checkpoint verified\n");
    printf("Verified entries: %ld\n", seq);

    return 0;

corrupt:
    fclose(f);

    // preserve evidence before reporting tampering
    preserve_log();

    printf("FAIL: first inconsistent entry near sequence %ld\n",
           seq == LONG_MAX ? seq : seq + 1);

    return 1;
}

// CHANGED CODE: save multiple events and create one checkpoint on disk
static int flush_batch(struct log_state *state) {
    if (state->pending == 0)
        return 1;

    // save log data before authenticating the checkpoint
    if (fflush(state->file) != 0 ||
        fsync(fileno(state->file)) != 0 ||
        !sync_dir("logs") ||
        !checkpoint(state->seq, state->prev)) {

        fprintf(stderr, "FAIL: write/checkpoint error\n");

        return 0;
    }

    // start a new batch
    state->pending = 0;

    return 1;
}

// CHANGED CODE: avoid rereading the entire log for each event
// instead --> keep the latest sequence and hash in memory
static int append_event(struct log_state *state,
                        int pid,
                        int uid,
                        const char *timestamp,
                        const char *operation,
                        const char *filename,
                        const char *destination) {

    char body[2048], hash[65];

    if (state->seq == LONG_MAX)
        return 0;

    // CHANGED CODE: record kernel time, syscall type, and destination path for renames
    int n = snprintf(body, sizeof(body),
                     "%ld|%ld|%d|%d|%s|%s|%s|%s|%s",
                     state->seq + 1,
                     (long)time(NULL),
                     pid,
                     uid,
                     timestamp,
                     operation,
                     filename,
                     destination,
                     state->prev);

    if (n < 0 || (size_t)n >= sizeof(body))
        return 0;

    // include the new event in the hash chain
    sha(body, hash);

    // avoid reopening the file for each event
    if (fprintf(state->file, "%s|%s\n", body, hash) < 0)
        return 0;

    // keep track of latest sequence and hash
    state->seq++;
    strcpy(state->prev, hash);

    // track how long events have been pending
    if (state->pending == 0)
        state->deadline = monotonic_ms() + FLUSH_MS;

    state->pending++;

    // save after every 100 events
    if (state->pending >= BATCH_SIZE)
        return flush_batch(state);

    return 1;
}

// CHANGED CODE: Support both original and updated event formats
// original format: PID UID FILENAME
// updated format: PID UID TIMESTAMP OPERATION FILENAME DESTINATION
static int parse_event(char *buf,
                       int *pid,
                       int *uid,
                       char timestamp[32],
                       char operation[16],
                       char path[701],
                       char destination[701]) {

    char extra;

    // receive PID, UID, timestamp, operation, and paths
    if (sscanf(buf, "%d %d %31s %15s %700s %700s %c",
               pid, uid, timestamp, operation,
               path, destination, &extra) == 6) {

        // make sure timestamp only contains numbers
        if (strspn(timestamp, "0123456789") != strlen(timestamp))
            return 0;

        errno = 0;
        (void)strtoull(timestamp, NULL, 10);

        if (errno == ERANGE)
            return 0;

        // only accept supported operations
        if (strcmp(operation, "OPENAT") != 0 &&
            strcmp(operation, "UNLINKAT") != 0 &&
            strcmp(operation, "RENAMEAT2") != 0)
            return 0;

        // only rename events use a second path
        if (strcmp(operation, "RENAMEAT2") != 0 &&
            strcmp(destination, "-") != 0)
            return 0;

    // allow testing with the existing collector
    } else if (sscanf(buf, "%d %d %700s %c",
                      pid, uid, path, &extra) == 3) {

        strcpy(timestamp, "-");
        strcpy(operation, "UNKNOWN");
        strcpy(destination, "-");

    } else {
        return 0;
    }

    // prevent invalid IDs and log delimiters like pipes or newlines
    return *pid >= 0 &&
           *uid >= 0 &&
           !strpbrk(path, "|\r\n") &&
           !strpbrk(destination, "|\r\n");
}

// CHANGED CODE: prevent incomplete messages from being logged
// if incomplete, daemon will not respond to client and will eventually timeout
static int read_message(int fd, char *buf, size_t size, long long deadline) {
    size_t used = 0;

    while (used + 1 < size && running) {
        long long remaining = deadline - monotonic_ms();

        if (remaining <= 0)
            return 0;

        // avoid blocking checkpoints
        // purpose: if client is slow or unresponsive, daemon will not wait indefinitely
        struct pollfd p = {fd, POLLIN, 0};

        int ready = poll(&p, 1, (int)remaining);

        if (ready < 0 && errno == EINTR)
            continue;

        if (ready <= 0)
            return 0;

        ssize_t n = read(fd, buf + used, size - used - 1);

        if (n < 0 && errno == EINTR)
            continue;

        if (n <= 0 || memchr(buf + used, '\0', (size_t)n))
            return 0;

        used += (size_t)n;
        buf[used] = '\0';

        // identify the end of the message
        char *end = strchr(buf, '\n');

        if (end != NULL)
            return end == buf + used - 1;
    }

    return 0;
}

// CHANGED CODE: prevent logging and verification from running together
// ensures that the daemon is stopped before verifying or sending events
static int acquire_lock(void) {
    int fd = open(LOCK, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);

    if (fd < 0)
        return -1;

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }

    return fd;
}

// CHANGED CODE: run daemon using cached state and periodic checkpoints
static int serve(void) {
    int lockfd = acquire_lock();

    int fd = -1;
    int status = 1;
    int bound = 0;

    // Start with an empty sequence and hash
    struct log_state state = {
        .seq = 0,
        .prev = ZERO,
        .pending = 0
    };

    if (lockfd < 0) {
        puts("FAIL: logger lock unavailable");
        return 1;
    }

    // read and verify existing logs only once bc they are cached in memory
    struct stat st;

    int exists = stat(LOG, &st) == 0;

    if (!exists && errno != ENOENT)
        goto cleanup;

    if ((exists && st.st_size > 0) || access(CP, F_OK) == 0) {
        if (verify(&state) != 0)
            goto cleanup;
    }

    // keep log open to reduce repeated file operations
    int logfd = open(LOG, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);

    if (logfd < 0)
        goto cleanup;

    state.file = fdopen(logfd, "a");

    if (!state.file) {
        close(logfd);
        goto cleanup;
    }

    // receive events from collector
    fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (fd < 0)
        goto cleanup;

    struct sockaddr_un addr = {0};

    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", SOCK);

    unlink(SOCK);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
        goto cleanup;

    bound = 1;

    if (listen(fd, 16) != 0 || chmod(SOCK, 0600) != 0)
        goto cleanup;

    // allow pending events to be saved before exiting
    struct sigaction sa = {0};

    sa.sa_handler = stop;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    // keep daemon running if a client disconnects
    signal(SIGPIPE, SIG_IGN);

    puts("Daemon running.");
    puts("Checkpoint interval: 100 events or 1 second.");
    puts("OK means accepted; checkpoints confirm persistence.");

    fflush(stdout);

    status = 0;

    while (running) {

        // save pending events after one second
        if (state.pending > 0 && monotonic_ms() >= state.deadline) {
            if (!flush_batch(&state)) {
                status = 1;
                break;
            }
        }

        // without this code, logger could keep waiting for a new event even when a checkpoint is overdue
        int timeout = state.pending
            ? (int)(state.deadline - monotonic_ms())
            : FLUSH_MS;

        if (timeout < 0)
            timeout = 0;

        struct pollfd p = {fd, POLLIN, 0};

        int ready = poll(&p, 1, timeout);

        if (ready < 0 && errno == EINTR)
            continue;

        if (ready < 0) {
            status = 1;
            break;
        }

        if (ready == 0 || !running)
            continue;

        // receive an incoming event
        int c = accept(fd, NULL, NULL);

        if (c < 0 && errno == EINTR)
            continue;

        if (c < 0) {
            status = 1;
            break;
        }

        // CHANGED CODE: include timestamps and syscall information
        char buf[1600];
        char timestamp[32];
        char operation[16];
        char path[701];
        char destination[701];

        int pid, uid;
        int ok = 0;

        // prevent slow clients from delaying checkpoints by using a deadline for reading messages
        long long deadline = monotonic_ms() + FLUSH_MS;

        if (state.pending > 0 && state.deadline < deadline)
            deadline = state.deadline;

        // process the updated collector message
        if (read_message(c, buf, sizeof(buf), deadline) &&
            parse_event(buf, &pid, &uid, timestamp,
                        operation, path, destination)) {

            ok = append_event(&state, pid, uid, timestamp,
                              operation, path, destination);

            // stop logging if writing fails
            if (!ok)
                status = 1;
        }

        // tell the client if the event was accepted after daemon has processed it
        const char *response = ok ? "OK\n" : "FAIL\n";

        (void)write_all(c, response, strlen(response));

        close(c);

        if (status != 0)
            break;
    }

    // CHANGED CODE: save remaining events and the final checkpoint before exiting
    if (status == 0 && !flush_batch(&state))
        status = 1;

cleanup:

    // close files, sockets, and locks
    if (state.file && fclose(state.file) != 0)
        status = 1;

    if (fd >= 0)
        close(fd);

    if (bound)
        unlink(SOCK);

    close(lockfd);

    return status;
}

// test the daemon manually
static int send_event(int pid, int uid, const char *path) {

    // prevent invalid message formatting
    if (strlen(path) > 700 || strpbrk(path, " \t\r\n|")) {
        puts("FAIL: path must not contain whitespace or pipes");
        return 1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (fd < 0)
        return 1;

    struct sockaddr_un addr = {0};

    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", SOCK);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        puts("FAIL: daemon not running");

        close(fd);

        return 1;
    }

    // send PID, UID, and filename
    char msg[1024];

    int n = snprintf(msg, sizeof(msg), "%d %d %s\n", pid, uid, path);

    if (write(fd, msg, n) != n) {
        close(fd);
        return 1;
    }

    // check if event was accepted
    char response[32] = {0};

    n = read(fd, response, sizeof(response) - 1);

    close(fd);

    if (n <= 0)
        return 1;

    printf("Daemon response: %s", response);

    return strncmp(response, "OK", 2) != 0;
}

// run daemon or verify logs or send test events
int main(int argc, char **argv) {

    // create secure locations for logs and checkpoints
    umask(077);

    mkdir("logs", 0700);
    mkdir("checkpoints", 0700);

    if (argc == 2 && !strcmp(argv[1], "daemon"))
        return serve();

    // CHANGED CODE: prevent checking logs with unfinished batches (events not yet saved to disk and checkpointed)
    if (argc == 2 && !strcmp(argv[1], "verify")) {
        int fd = acquire_lock();

        if (fd < 0) {
            puts("Stop the daemon before verifying.");
            return 1;
        }

        int result = verify(NULL);

        close(fd);

        return result;
    }

    if (argc == 5 && !strcmp(argv[1], "send"))
        return send_event(atoi(argv[2]), atoi(argv[3]), argv[4]);

    // purpose: provide instructions for using the logger program
    puts("Usage:");
    puts("./logger daemon");
    puts("./logger verify");
    puts("./logger send PID UID FILENAME");

    return 1;
}