// main phase 4 changes: witness server, TLS, merkle tree, key rotation, crash recovery, and evidence preservation!!!!!!!

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <limits.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>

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

// PHASE 4 ADDITION: files for crash recovery, merkle batches, and safe key swaps.
#define WAL "logs/wal.log"
#define MERKLE "checkpoints/merkle.dat"
#define CP_TMP CP ".tmp"
#define KEY_TMP KEY ".tmp"

// PHASE 4 ADDITION: rotate key every 1000 events
#define EPOCH_EVENTS 1000

// PHASE 4 ADDITION: limits for batched socket messages
#define MAX_IPC 128
#define MAX_CLIENTS 4

// PHASE 4 ADDITION: witness server port!!!
#define WITNESS_PORT 9443

static volatile sig_atomic_t running = 1;

// CHANGED CODE: keep the latest log information in memory
// this avoids rereading the entire log for each event!!
struct log_state {
    FILE *file;
    long seq;
    char prev[65];
    unsigned int pending;
    long long deadline;

    // PHASE 4 ADDITION: wal file, merkle leaves for current batch, witness status
    int walfd;
    char leaves[BATCH_SIZE][65];
    int witness_behind;
};

// PHASE 4 ADDITION: Key file now stores epoch number with the key.
struct keyfile {
    uint64_t epoch;
    unsigned char k[32];
};

// PHASE 4 ADDITION: one checkpoint record saved by witness
struct record {
    long first;
    long last;
    char hash[65];
    char root[65];
};

// PHASE 4 ADDITION: connected client w/ leftover bytes, socket now stays open
struct client {
    int fd;
    size_t used;
    char buf[2048];
};

// PHASE 4 ADDITION: Parsed event --> lets us check a whole batch before saving
struct parsed {
    int pid;
    int uid;
    char timestamp[32];
    char operation[16];
    char path[701];
    char destination[701];
};

static SSL_CTX *witness_ctx = NULL;

// Stop the daemon.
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
// PHASE 4 ADDITION: takes a path so the wal can be saved too
static void preserve_log(const char *source) {
    int in = open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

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

// Create SHA-256 hash of event data
static void sha(const char *s, char out[65]) {
    unsigned char h[32];

    SHA256((const unsigned char *)s, strlen(s), h);
    hex(h, 32, out);
}

// read or create the key used for checkpoints
// purpse of key is to generate/verify HMAC signature of each checkpoint
static int keyread(struct keyfile *key, int create) {
    int fd = open(KEY, O_RDONLY | O_NOFOLLOW);

    if (fd < 0 && errno == ENOENT && create) {
        struct keyfile tmp = {0};

        if (RAND_bytes(tmp.k, 32) != 1)
            return 0;

        fd = open(KEY, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);

        if (fd < 0)
            return 0;

        int ok = write_all(fd, &tmp, sizeof(tmp)) && fsync(fd) == 0;

        close(fd);
        OPENSSL_cleanse(&tmp, sizeof(tmp));

        if (!ok)
            return 0;

        fd = open(KEY, O_RDONLY | O_NOFOLLOW);
    }

    if (fd < 0)
        return 0;

    // check the key's size, owner, and permissions before authenticating checkpoints.
    struct stat st;

    int ok = fstat(fd, &st) == 0 &&
             S_ISREG(st.st_mode) &&
             st.st_uid == geteuid() &&
             (st.st_mode & 077) == 0 &&
             st.st_size == (off_t)sizeof(*key) &&
             read(fd, key, sizeof(*key)) == (ssize_t)sizeof(*key);

    close(fd);

    return ok;
}

// PHASE 4 ADDITION: Replace key file w/ the new epoch key.
// rename is atomic so we never end up with half a key
static int keysave(const struct keyfile *key) {
    int fd = open(KEY_TMP, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);

    if (fd < 0)
        return 0;

    int ok = write_all(fd, key, sizeof(*key)) && fsync(fd) == 0;

    close(fd);

    return ok && rename(KEY_TMP, KEY) == 0 && sync_dir("checkpoints");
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

// PHASE 4 ADDITION: move key to next epoch, one way so old keys can't be rebuilt.
static int rotate_key(struct keyfile *key) {
    unsigned char next[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    const char *label = "next-epoch";

    if (!HMAC(EVP_sha256(), key->k, 32,
              (const unsigned char *)label, strlen(label), next, &n) || n != 32)
        return 0;

    memcpy(key->k, next, 32);
    key->epoch++;
    OPENSSL_cleanse(next, sizeof(next));

    return 1;
}

// save the latest sequence and hash every time a batch of events is written to disk
static int checkpoint(long seq, const char hash[65]) {
    struct keyfile key;
    char data[256], sig[65];
    int rotated = 0;

    if (!keyread(&key, 1))
        return 0;

    // PHASE 4 ADDITION: rotate key when we reach a new epoch
    while (key.epoch < (uint64_t)(seq / EPOCH_EVENTS)) {
        if (!rotate_key(&key))
            return 0;

        rotated = 1;
    }

    snprintf(data, sizeof(data), "%llu|%ld|%s",
             (unsigned long long)key.epoch, seq, hash);

    if (!mac(data, key.k, sig))
        return 0;

    int fd = open(CP_TMP, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);

    if (fd < 0)
        return 0;

    char line[400];
    int n = snprintf(line, sizeof(line), "%s|%s\n", data, sig);

    int ok = write_all(fd, line, (size_t)n) && fsync(fd) == 0;

    close(fd);

    // PHASE 4 ADDITION: save new key after tmp checpoint exists
    // if we crash here, recover can still use the tmp checkpoint
    if (ok && rotated) {
        ok = keysave(&key);

        if (ok)
            printf("Key rotated: epoch %llu\n", (unsigned long long)key.epoch);
    }

    OPENSSL_cleanse(&key, sizeof(key));

    if (!ok || rename(CP_TMP, CP) != 0)
        return 0;

    // CHANGED CODE: sync checkpoint directory & file to preserve data during a crash
    return sync_dir("checkpoints");
}

// checks checkpoint file for valid sequence and hash
// PHASE 4 ADDITION: Takes a path (for tmp checkpoint) and checks key epoch
static int readcp(const char *path, long *seq, char hash[65]) {
    FILE *f = fopen(path, "r");

    if (!f)
        return 0;

    char line[512], sig[65], extra;
    char data[256], expected[65];
    unsigned long long epoch;

    int ok = fgets(line, sizeof(line), f) != NULL;

    fclose(f);

    if (!ok ||
        sscanf(line, "%llu|%ld|%64[0-9a-f]|%64[0-9a-f]%c",
               &epoch, seq, hash, sig, &extra) != 5 ||
        extra != '\n' ||
        *seq < 0 ||
        strlen(hash) != 64 ||
        strlen(sig) != 64)
        return 0;

    struct keyfile key;

    if (!keyread(&key, 0) || key.epoch != epoch)
        return 0;

    snprintf(data, sizeof(data), "%llu|%ld|%s", epoch, *seq, hash);

    ok = mac(data, key.k, expected) &&
         CRYPTO_memcmp(sig, expected, 64) == 0;

    OPENSSL_cleanse(&key, sizeof(key));

    return ok;
}

// PHASE 4 ADDITION: merkle leaf hash, L prefix keeps leaves different from nodes
static void leaf_hash(const char *entry_hash, char out[65]) {
    char data[80];

    snprintf(data, sizeof(data), "L%s", entry_hash);
    sha(data, out);
}

// PHASE 4 ADDITION: merkle parent hash of two children
static void node_hash(const char *left, const char *right, char out[65]) {
    char data[140];

    snprintf(data, sizeof(data), "N%s%s", left, right);
    sha(data, out);
}

// PHASE 4 ADDITION: build one level up, odd node just moves up
static int merkle_level(char tree[][65], int n) {
    int next = 0;

    for (int i = 0; i < n; i += 2) {
        char out[65];

        if (i + 1 < n)
            node_hash(tree[i], tree[i + 1], out);
        else
            strcpy(out, tree[i]);

        strcpy(tree[next++], out);
    }

    return next;
}

// PHASE 4 ADDITION: get root of one batch.
static void merkle_root(char leaves[][65], int n, char out[65]) {
    char tree[BATCH_SIZE][65];

    memcpy(tree, leaves, (size_t)n * 65);

    while (n > 1)
        n = merkle_level(tree, n);

    strcpy(out, tree[0]);
}

// PHASE 4 ADDITION: open mutual TLS connection to witness
static SSL *witness_open(void) {
    if (!witness_ctx) {
        witness_ctx = SSL_CTX_new(TLS_client_method());

        if (!witness_ctx)
            return NULL;

        SSL_CTX_set_min_proto_version(witness_ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(witness_ctx, SSL_VERIFY_PEER, NULL);

        if (SSL_CTX_load_verify_locations(witness_ctx, "certs/ca.crt", NULL) != 1 ||
            SSL_CTX_use_certificate_file(witness_ctx, "certs/client.crt",
                                         SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_use_PrivateKey_file(witness_ctx, "certs/client.key",
                                        SSL_FILETYPE_PEM) != 1) {

            SSL_CTX_free(witness_ctx);
            witness_ctx = NULL;
            return NULL;
        }
    }

    // WITNESS_HOST can point to another machine (IP address)!
    const char *host = getenv("WITNESS_HOST");

    struct sockaddr_in addr = {0};

    addr.sin_family = AF_INET;
    addr.sin_port = htons(WITNESS_PORT);

    if (inet_pton(AF_INET, host ? host : "127.0.0.1", &addr.sin_addr) != 1)
        return NULL;

    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0)
        return NULL;

    // don't hang daemon if witness is stuck
    struct timeval tv = {2, 0};

    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return NULL;
    }

    SSL *ssl = SSL_new(witness_ctx);

    // PHASE 4 ADDITION: checks the witness certificate matches its identity.
    if (!ssl ||
        SSL_set_fd(ssl, fd) != 1 ||
        SSL_set1_host(ssl, "localhost") != 1 ||
        SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }

    return ssl;
}

// PHASE 4 ADDITION: close witness connection
static void witness_close(SSL *ssl) {
    int fd = SSL_get_fd(ssl);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
}

// PHASE 4 ADDITION: read one line from witness
static int witness_line(SSL *ssl, char *buf, size_t size) {
    size_t i = 0;

    while (i < size - 1) {
        char ch;

        if (SSL_read(ssl, &ch, 1) != 1)
            return 0;

        if (ch == '\n') {
            buf[i] = '\0';
            return 1;
        }

        buf[i++] = ch;
    }

    return 0;
}

// PHASE 4 ADDITION: Send one checkpoint record
// returns 1 = saved, 0 = witness unreachable, -1 = witness rejected it
static int witness_send(const char *msg) {
    SSL *ssl = witness_open();

    if (!ssl)
        return 0;

    char reply[64];
    int result = 0;

    if (SSL_write(ssl, msg, (int)strlen(msg)) > 0 &&
        witness_line(ssl, reply, sizeof(reply))) {

        if (strcmp(reply, "ACK CHECKPOINT") == 0)
            result = 1;
        else if (strcmp(reply, "CONFLICT") == 0)
            result = -1;
    }

    witness_close(ssl);

    if (result == -1)
        fprintf(stderr, "ALERT: witness rejected checkpoint, history does not match!!\n");

    return result;
}

// PHASE 4 ADDITION: resend saved batches the witness may have missed.
static int sync_witness(void) {
    long cpseq;
    char cphash[65], line[256], msg[300];

    if (!readcp(CP, &cpseq, cphash))
        return 0;

    FILE *f = fopen(MERKLE, "r");

    if (!f)
        return 1;

    int result = 1;

    while (result == 1 && fgets(line, sizeof(line), f)) {
        unsigned long long epoch;
        long first, last;

        if (sscanf(line, "%llu %ld %ld", &epoch, &first, &last) != 3 || last > cpseq)
            continue;

        snprintf(msg, sizeof(msg), "CHECKPOINT %s", line);
        result = witness_send(msg);
    }

    fclose(f);

    // PHASE 4 ADDITION: returns the witness result so conflicts are not ignored.
    return result;
}

// PHASE 4 ADDITION: download all checkpoint records from witness
static int load_witness(struct record **out, size_t *count) {
    *out = NULL;
    *count = 0;

    SSL *ssl = witness_open();

    if (!ssl)
        return 0;

    char line[512];
    size_t cap = 0;
    int ok = 0;

    if (SSL_write(ssl, "LIST\n", 5) == 5) {
        while (witness_line(ssl, line, sizeof(line))) {
            if (strcmp(line, "END") == 0) {
                ok = 1;
                break;
            }

            struct record r;
            unsigned long long epoch;

            if (sscanf(line, "CHECKPOINT %llu %ld %ld %64s %64s",
                       &epoch, &r.first, &r.last, r.hash, r.root) != 5 ||
                r.first < 1 || r.last < r.first || r.last - r.first >= BATCH_SIZE)
                break;

            if (*count == cap) {
                cap = cap ? cap * 2 : 64;

                struct record *bigger = realloc(*out, cap * sizeof(r));

                if (!bigger)
                    break;

                *out = bigger;
            }

            (*out)[(*count)++] = r;
        }
    }

    witness_close(ssl);

    return ok;
}

// CHANGED CODE: verify logs, load the latest state, and preserve altered logs
static int verify(struct log_state *state) {
    long cpseq, seq = 0, n;

    char cphash[65], prev[65] = ZERO;
    char seen[65] = "";

    // increases buffer size for kernel timestamps and additional syscall data (like dletions and renames)
    char line[4096], body[4096];
    char stored[65], calc[65];

    if (!readcp(CP, &cpseq, cphash)) {

        // save evidence before reporting the error
        preserve_log(LOG);

        puts("FAIL: checkpoint missing or invalid");
        return 1;
    }

    // PHASE 4 ADDITION: new checkpoint w/ no events yet
    if (cpseq == 0)
        strcpy(seen, ZERO);

    FILE *f = fopen(LOG, "r");

    if (!f) {
        puts("FAIL: log missing");
        return 1;
    }

    // PHASE 4 ADDITION: get witness records to compare against local log.
    struct record *recs = NULL;
    size_t count = 0, r = 0;
    int online = load_witness(&recs, &count);
    int witness_bad = 0;
    long witnessed = 0;
    char leaves[BATCH_SIZE][65];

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

        // PHASE 4 ADDITION: rebuild Merkle root and compare w/ witness copy
        if (!witness_bad && r < count && seq >= recs[r].first && seq <= recs[r].last) {
            leaf_hash(stored, leaves[seq - recs[r].first]);

            if (seq == recs[r].last) {
                char root[65];

                merkle_root(leaves, (int)(recs[r].last - recs[r].first + 1), root);

                if (strcmp(stored, recs[r].hash) != 0 || strcmp(root, recs[r].root) != 0) {
                    witness_bad = 1;
                } else {
                    witnessed = seq;
                    r++;
                }
            }
        }
    }

    if (ferror(f))
        goto corrupt;

    fclose(f);

    // detect missing or altered entries by comparing log with authenticated checkpoint
    if (seq != cpseq || strcmp(seen, cphash) != 0) {

        // keep copy of the suspicious log
        preserve_log(LOG);
        free(recs);

        printf("FAIL: checkpoint mismatch or log truncation "
               "(checkpoint sequence %ld, log sequence %ld)\n",
               cpseq, seq);

        return 1;
    }

    // PHASE 4 ADDITION: catches a rewritten log even if local checkpoint looks valid
    if (witness_bad || r < count) {
        printf("FAIL: witness mismatch, history was rewritten or removed "
               "(witnessed batch %ld-%ld)\n", recs[r].first, recs[r].last);

        preserve_log(LOG);
        free(recs);

        return 1;
    }

    free(recs);

    // store verified sequence and hash in memory
    if (state != NULL) {
        state->seq = seq;
        strcpy(state->prev, prev);
    }

    printf("PASS: log hash chain and checkpoint verified\n");
    printf("Verified entries: %ld\n", seq);

    // PHASE 4 ADDITION: Show how much the witness was able to confirm.
    if (online)
        printf("Witness confirmed through sequence %ld\n", witnessed);
    else
        printf("WARNING: witness unreachable, only local checks were done\n");

    return 0;

corrupt:
    fclose(f);
    free(recs);

    // preserve evidence before reporting tampering
    preserve_log(LOG);

    printf("FAIL: first inconsistent entry near sequence %ld\n",
           seq == LONG_MAX ? seq : seq + 1);

    return 1;
}

// CHANGED CODE: save multiple events and create one checkpoint on disk
static int flush_batch(struct log_state *state) {
    if (state->pending == 0)
        return 1;

    // PHASE 4 ADDITION: save merkle root of this batch
    char root[65], record[256];
    long first = state->seq - (long)state->pending + 1;

    merkle_root(state->leaves, (int)state->pending, root);

    int len = snprintf(record, sizeof(record), "%ld %ld %ld %s %s\n",
                       state->seq / EPOCH_EVENTS, first, state->seq,
                       state->prev, root);

    int mfd = open(MERKLE, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);

    if (mfd < 0)
        return 0;

    int saved = write_all(mfd, record, (size_t)len) && fsync(mfd) == 0;

    close(mfd);

    // save log data before authenticating the checkpoint
    if (!saved ||
        fflush(state->file) != 0 ||
        fsync(fileno(state->file)) != 0 ||
        !sync_dir("logs") ||
        !checkpoint(state->seq, state->prev)) {

        fprintf(stderr, "FAIL: write/checkpoint error\n");

        return 0;
    }

    // PHASE 4 ADDITION: clears the wal after checkpoint is saved.
    if (ftruncate(state->walfd, 0) != 0 ||
        fsync(state->walfd) != 0)
        return 0;

    // start a new batch
    state->pending = 0;

    // PHASE 4 ADDITION: sends checkpoint and stops logging if history conflicts.
    int result;

    if (state->witness_behind) {
        result = sync_witness();
    } else {
        char msg[300];

        snprintf(msg, sizeof(msg), "CHECKPOINT %s", record);

        result = witness_send(msg);
    }

    if (result < 0) {
        preserve_log(LOG);
        return 0;
    }

    state->witness_behind = result == 0;

    if (state->witness_behind) {
        fprintf(stderr, "WARNING: witness unreachable, will resend later\n");
    }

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

    // PHASE 4 ADDITION: write to wal first w/ a mac --> it can't be faked
    // this is what survives a kill -9 before the batch is flushed
    char record[2200], sig[65], wal[2300];
    struct keyfile key;

    snprintf(record, sizeof(record), "%s|%s", body, hash);

    if (!keyread(&key, 0) || !mac(record, key.k, sig))
        return 0;

    OPENSSL_cleanse(&key, sizeof(key));

    int w = snprintf(wal, sizeof(wal), "%s|%s\n", record, sig);

    // PHASE 4 ADDITION: saves the wal to disk before writing to main log.
    if (!write_all(state->walfd, wal, (size_t)w) ||
        fdatasync(state->walfd) != 0)
        return 0;

    // avoid reopening the file for each event
    if (fprintf(state->file, "%s|%s\n", body, hash) < 0)
        return 0;

    // keep track of latest sequence and hash
    state->seq++;
    strcpy(state->prev, hash);

    // PHASE 4 ADDITION: keep leaf hash for this batch
    leaf_hash(hash, state->leaves[state->pending]);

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

    // Receive PID, UID, timestamp, operation, and paths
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
// PHASE 4 ADDITION: reads one line at a time since a batch has many lines
static int read_line(struct client *c, char *line, size_t size, long long deadline) {
    while (running) {
        char *end = memchr(c->buf, '\n', c->used);

        if (end != NULL) {
            size_t len = (size_t)(end - c->buf) + 1;

            if (len >= size)
                return 0;

            memcpy(line, c->buf, len);
            line[len] = '\0';

            c->used -= len;
            memmove(c->buf, c->buf + len, c->used);

            return 1;
        }

        long long remaining = deadline - monotonic_ms();

        if (c->used == sizeof(c->buf) || remaining <= 0)
            return 0;

        // avoid blocking checkpoints
        // purpose: if client is slow or unresponsive, daemon will not wait indefinitely
        struct pollfd p = {c->fd, POLLIN, 0};

        int ready = poll(&p, 1, (int)remaining);

        if (ready < 0 && errno == EINTR)
            continue;

        if (ready <= 0)
            return 0;

        ssize_t n = read(c->fd, c->buf + c->used, sizeof(c->buf) - c->used);

        if (n < 0 && errno == EINTR)
            continue;

        if (n <= 0 || memchr(c->buf + c->used, '\0', (size_t)n))
            return 0;

        c->used += (size_t)n;
    }

    return 0;
}

// PHASE 4 ADDITION: handle one batch (or 1 single event) from a client
// returns 1 to keep the connection open, 0 to close it
static int handle_client(struct log_state *state, struct client *c, int *status) {
    static struct parsed events[MAX_IPC];

    char line[1600];
    int count = 1, batch = 0;

    // prevent slow clients from delaying checkpoints by using a deadline for reading messages
    long long deadline = monotonic_ms() + FLUSH_MS;

    if (!read_line(c, line, sizeof(line), deadline))
        return 0;

    if (strncmp(line, "BATCH ", 6) == 0) {
        batch = 1;
        count = atoi(line + 6);
    }

    int ok = count > 0 && count <= MAX_IPC;

    // check every line first so a bad batch is not half saved
    for (int i = 0; ok && i < count; i++) {
        struct parsed *e = &events[i];

        if (batch && !read_line(c, line, sizeof(line), deadline))
            ok = 0;
        else
            ok = parse_event(line, &e->pid, &e->uid, e->timestamp,
                             e->operation, e->path, e->destination);
    }

    if (ok) {
        for (int i = 0; ok && i < count; i++) {
            struct parsed *e = &events[i];

            ok = append_event(state, e->pid, e->uid, e->timestamp,
                              e->operation, e->path, e->destination);
        }

        // one sync per batch before we say OK
        if (ok && fdatasync(state->walfd) != 0)
            ok = 0;

        // stop logging if writing fails!!!
        if (!ok)
            *status = 1;
    }

    // tell the client if the event was accepted after daemon has processed it
    char response[32] = "FAIL\n";

    if (ok && batch)
        snprintf(response, sizeof(response), "OK %d\n", count);
    else if (ok)
        strcpy(response, "OK\n");

    int sent = write_all(c->fd, response, strlen(response));

    return batch && ok && sent;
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
        .pending = 0,
        .walfd = -1
    };

    // PHASE 4 ADDITION: connected clients, -1 = free slot.
    struct client clients[MAX_CLIENTS];

    for (int i = 0; i < MAX_CLIENTS; i++)
        clients[i].fd = -1;

    if (lockfd < 0) {
        puts("FAIL: logger lock unavailable");
        return 1;
    }

    // PHASE 4 ADDITION: leftover wal means we crashed, don't overwrite it
    struct stat st;

    if (stat(WAL, &st) == 0 && st.st_size > 0) {
        puts("FAIL: unfinished WAL found, run ./logger recover");
        goto cleanup;
    }

    // read and verify existing logs only once bc they are cached in memory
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

    // PHASE 4 ADDITION: open wal and make the first checkpoint right away
    state.walfd = open(WAL, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);

    if (state.walfd < 0)
        goto cleanup;

    if (access(CP, F_OK) != 0 && !checkpoint(0, ZERO))
        goto cleanup;

    // PHASE 4 ADDITION: catches up the witness and checks for conflicts.
    int result = sync_witness();

    if (result < 0) {
        preserve_log(LOG);
        goto cleanup;
    }

    state.witness_behind = result == 0;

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

        // PHASE 4 ADDITION: watch the listening socket and open clients tg
        struct pollfd p[MAX_CLIENTS + 1];

        p[0] = (struct pollfd){fd, POLLIN, 0};

        for (int i = 0; i < MAX_CLIENTS; i++)
            p[i + 1] = (struct pollfd){clients[i].fd, POLLIN, 0};

        int ready = poll(p, MAX_CLIENTS + 1, timeout);

        if (ready < 0 && errno == EINTR)
            continue;

        if (ready < 0) {
            status = 1;
            break;
        }

        if (ready == 0 || !running)
            continue;

        // process the updated collector messages
        for (int i = 0; i < MAX_CLIENTS && status == 0; i++) {
            if (clients[i].fd < 0 || !p[i + 1].revents)
                continue;

            if (!handle_client(&state, &clients[i], &status)) {
                close(clients[i].fd);
                clients[i].fd = -1;
            }
        }

        if (status != 0)
            break;

        // receive an incoming connection
        if (p[0].revents) {
            int c = accept(fd, NULL, NULL);

            if (c < 0 && errno == EINTR)
                continue;

            if (c < 0) {
                status = 1;
                break;
            }

            int slot = 0;

            while (slot < MAX_CLIENTS && clients[slot].fd >= 0)
                slot++;

            if (slot == MAX_CLIENTS) {
                close(c);
            } else {
                clients[slot].fd = c;
                clients[slot].used = 0;
            }
        }
    }

    // CHANGED CODE: save remaining events and the final checkpoint before exiting
    if (status == 0 && !flush_batch(&state))
        status = 1;

cleanup:

    // close files, sockets, and locks
    // PHASE 4 ADDITION: close clients and wal
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i].fd >= 0)
            close(clients[i].fd);
    }

    if (state.walfd >= 0)
        close(state.walfd);

    if (state.file && fclose(state.file) != 0)
        status = 1;

    if (fd >= 0)
        close(fd);

    if (bound)
        unlink(SOCK);

    close(lockfd);

    return status;
}

// PHASE 4 ADDITION: check log up to the checkpoint and find where that point ends
static int find_checkpoint_end(long cpseq, const char *cphash, off_t *end) {
    FILE *f = fopen(LOG, "r");

    if (!f)
        return 0;

    char line[4096], calc[65], prev[65] = ZERO;
    long seq = 0, n;

    while (seq < cpseq && fgets(line, sizeof(line), f)) {
        char *last = strrchr(line, '|');

        if (!last || strlen(last + 1) != 65)
            break;

        last[65] = '\0';
        *last = '\0';

        char *previous = strrchr(line, '|');

        sha(line, calc);

        if (!previous || strcmp(previous + 1, prev) != 0 ||
            strcmp(calc, last + 1) != 0 ||
            sscanf(line, "%ld|", &n) != 1 || n != seq + 1)
            break;

        seq = n;
        strcpy(prev, calc);
    }

    *end = ftello(f);
    fclose(f);

    return seq == cpseq && strcmp(prev, cphash) == 0;
}

// PHASE 4 ADDITION: drop merkle lines from a batch that never got checkpointed
static int trim_merkle(long cpseq) {
    FILE *in = fopen(MERKLE, "r");

    if (!in)
        return errno == ENOENT;

    FILE *out = fopen(MERKLE ".tmp", "w");

    if (!out) {
        fclose(in);
        return 0;
    }

    char line[256];
    long epoch, first, last;

    while (fgets(line, sizeof(line), in)) {
        if (sscanf(line, "%ld %ld %ld", &epoch, &first, &last) == 3 &&
            last <= cpseq && strchr(line, '\n'))
            fputs(line, out);
    }

    fclose(in);

    int ok = fflush(out) == 0 && fsync(fileno(out)) == 0;

    if (fclose(out) != 0)
        ok = 0;

    return ok && rename(MERKLE ".tmp", MERKLE) == 0;
}

// PHASE 4 ADDITION: rebuild the log from wal after a crash
static int recover(void) {
    long cpseq;
    char cphash[65];

    // tmp checkpoint is used if we crashed in the middle of a key rotation
    if (!readcp(CP, &cpseq, cphash)) {
        if (!readcp(CP_TMP, &cpseq, cphash) || rename(CP_TMP, CP) != 0) {
            puts("FAIL: no valid checkpoint, cannot recover");
            return 1;
        }
    }

    off_t end;
    struct stat st;

    // damage before the checkpoint is tampering, NOT a crash!!!!!!!!!
    if (!find_checkpoint_end(cpseq, cphash, &end) || stat(LOG, &st) != 0) {
        preserve_log(LOG);
        puts("FAIL: log does not match checkpoint, not recovering");
        return 1;
    }

    // keep a copy of anything we cut off.
    if (st.st_size > end) {
        preserve_log(LOG);

        if (truncate(LOG, end) != 0)
            return 1;
    }

    if (!trim_merkle(cpseq))
        return 1;

    static struct log_state state;

    state.seq = cpseq;
    strcpy(state.prev, cphash);

    state.file = fopen(LOG, "a");
    state.walfd = open(WAL, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);

    FILE *wal = fopen(WAL, "r");
    struct keyfile key;

    if (!state.file || state.walfd < 0 || !wal || !keyread(&key, 0)) {
        puts("FAIL: could not open recovery files");
        return 1;
    }

    char line[4096], sig[65], calc[65];
    long n;
    int bad = 0;

    while (state.pending < BATCH_SIZE && fgets(line, sizeof(line), wal)) {
        // half written last line was never acknowledged so skip it
        if (!strchr(line, '\n'))
            break;

        line[strcspn(line, "\n")] = '\0';

        // already in the checkpointed log
        if (sscanf(line, "%ld|", &n) == 1 && n <= cpseq)
            continue;

        char *macfield = strrchr(line, '|');

        if (!macfield) {
            bad = 1;
            break;
        }

        *macfield++ = '\0';

        if (!mac(line, key.k, sig) || strlen(macfield) != 64 ||
            CRYPTO_memcmp(sig, macfield, 64) != 0) {
            bad = 1;
            break;
        }

        char body[4096];

        snprintf(body, sizeof(body), "%s", line);

        char *hash = strrchr(body, '|');

        if (!hash) {
            bad = 1;
            break;
        }

        *hash++ = '\0';

        char *previous = strrchr(body, '|');

        sha(body, calc);

        if (!previous || strcmp(previous + 1, state.prev) != 0 ||
            strcmp(calc, hash) != 0 || n != state.seq + 1) {
            bad = 1;
            break;
        }

        fprintf(state.file, "%s\n", line);

        state.seq = n;
        strcpy(state.prev, calc);
        leaf_hash(calc, state.leaves[state.pending++]);
    }

    fclose(wal);
    OPENSSL_cleanse(&key, sizeof(key));

    // PHASE 4 ADDITION: keeps the wal if recovery detects tampering.
    if (bad) {
        puts("FAIL: invalid WAL record, recovery stopped");
        preserve_log(WAL);

        fclose(state.file);
        close(state.walfd);

        return 1;
    }

    long recovered = state.pending;

    // PHASE 4 ADDITION: resends missed checkpoints during recovery.
    state.witness_behind = 1;

    int ok = flush_batch(&state) &&
            ftruncate(state.walfd, 0) == 0 &&
            fsync(state.walfd) == 0;

    close(state.walfd);

    if (fclose(state.file) != 0 || !ok) {
        puts("FAIL: recovery could not be saved");
        return 1;
    }

    // PHASE 4 ADDITION: checks recovered history against the witness
    if (sync_witness() < 0) {
        preserve_log(LOG);
        return 1;
    }

    printf("Recovered %ld entries from WAL\n", recovered);

    return verify(NULL);
}

// PHASE 4 ADDITION: print a Merkle proof for one entry
static int prove(long target) {
    FILE *f = fopen(MERKLE, "r");

    if (!f) {
        puts("FAIL: no merkle batches yet");
        return 1;
    }

    char line[4096], root[65], r[65];
    long epoch, a, b, first = 0, last = 0;
    char hash[65];

    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%ld %ld %ld %64s %64s", &epoch, &a, &b, hash, r) == 5 &&
            a <= target && target <= b && b - a < BATCH_SIZE) {
            first = a;
            last = b;
            strcpy(root, r);
        }
    }

    fclose(f);

    f = fopen(LOG, "r");

    if (!first || !f) {
        puts("FAIL: sequence is not in a saved batch");

        if (f)
            fclose(f);

        return 1;
    }

    char tree[BATCH_SIZE][65];
    char entry[4096] = "";
    int count = 0;
    long seq;

    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%ld|", &seq) != 1 || seq < first || seq > last)
            continue;

        line[strcspn(line, "\n")] = '\0';

        char *stored = strrchr(line, '|');

        if (!stored || count >= BATCH_SIZE)
            break;

        if (seq == target)
            strcpy(entry, line);

        // hash the real content so edited entries don't get a proof
        *stored = '\0';
        sha(line, hash);
        leaf_hash(hash, tree[count++]);
    }

    fclose(f);

    char check[65] = "";

    if (count == last - first + 1)
        merkle_root(tree, count, check);

    if (!entry[0] || strcmp(check, root) != 0) {
        puts("FAIL: batch was modified, cannot make proof");
        return 1;
    }

    printf("SEQ %ld\n", target);
    printf("ENTRY %s\n", entry);

    int index = (int)(target - first);

    while (count > 1) {
        int sibling = index ^ 1;

        if (sibling < count)
            printf("%c %s\n", sibling < index ? 'L' : 'R', tree[sibling]);

        count = merkle_level(tree, count);
        index /= 2;
    }

    return 0;
}

// PHASE 4 ADDITION: check one entry against the witness w/o reading the whole log
static int verify_proof(const char *path) {
    FILE *f = fopen(path, "r");

    if (!f) {
        puts("FAIL: cannot open proof");
        return 1;
    }

    char line[4200], current[65], next[65], sibling[65];
    long target, seq;

    if (!fgets(line, sizeof(line), f) ||
        sscanf(line, "SEQ %ld", &target) != 1 ||
        !fgets(line, sizeof(line), f) ||
        strncmp(line, "ENTRY ", 6) != 0)
        goto bad;

    line[strcspn(line, "\n")] = '\0';

    char *entry = line + 6;
    char *stored = strrchr(entry, '|');

    if (!stored)
        goto bad;

    *stored++ = '\0';
    sha(entry, current);

    if (strcmp(current, stored) != 0 ||
        sscanf(entry, "%ld|", &seq) != 1 || seq != target)
        goto bad;

    leaf_hash(stored, current);

    // walk up the tree using the sibling hashes
    char step[100], side;

    while (fgets(step, sizeof(step), f)) {
        if (sscanf(step, "%c %64[0-9a-f]", &side, sibling) != 2 ||
            (side != 'L' && side != 'R'))
            goto bad;

        if (side == 'L')
            node_hash(sibling, current, next);
        else
            node_hash(current, sibling, next);

        strcpy(current, next);
    }

    fclose(f);

    struct record *recs;
    size_t count;

    if (!load_witness(&recs, &count)) {
        free(recs);
        puts("FAIL: witness unreachable");
        return 1;
    }

    int result = 1;
    const char *message = "FAIL: entry has not been witnessed";

    for (size_t i = 0; i < count; i++) {
        if (target < recs[i].first || target > recs[i].last)
            continue;

        if (strcmp(current, recs[i].root) == 0) {
            result = 0;
            message = "PASS: entry matches witnessed merkle root";
        } else {
            message = "FAIL: proof does not match witnessed merkle root";
        }
    }

    free(recs);
    puts(message);

    return result;

bad:
    fclose(f);
    puts("FAIL: invalid proof");
    return 1;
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

    // keep running if a client or the witness disconnects
    signal(SIGPIPE, SIG_IGN);

    if (argc == 2 && !strcmp(argv[1], "daemon"))
        return serve();

    // CHANGED CODE: prevent checking logs with unfinished batches (events not yet saved to disk and checkpointed)
    // PHASE 4 ADDITION: recover uses the same lock
    if (argc == 2 && (!strcmp(argv[1], "verify") || !strcmp(argv[1], "recover"))) {
        int fd = acquire_lock();

        if (fd < 0) {
            puts("Stop the daemon before verifying.");
            return 1;
        }

        int result;
        struct stat st;

        if (!strcmp(argv[1], "recover")) {
            result = recover();
        } else if (stat(WAL, &st) == 0 && st.st_size > 0) {
            puts("FAIL: unfinished WAL found, run ./logger recover");
            result = 1;
        } else {
            result = verify(NULL);
        }

        close(fd);

        return result;
    }

    // PHASE 4 ADDITION: Merkle proof commands.
    if (argc == 3 && !strcmp(argv[1], "prove"))
        return prove(atol(argv[2]));

    if (argc == 3 && !strcmp(argv[1], "verify-proof"))
        return verify_proof(argv[2]);

    if (argc == 5 && !strcmp(argv[1], "send"))
        return send_event(atoi(argv[2]), atoi(argv[3]), argv[4]);

    // purpose: provide instructions for using the logger program
    puts("Usage:");
    puts("./logger daemon");
    puts("./logger verify");
    // PHASE 4 ADDITION: new commands!
    puts("./logger recover");
    puts("./logger prove SEQ");
    puts("./logger verify-proof FILE");
    puts("./logger send PID UID FILENAME");

    return 1;
}