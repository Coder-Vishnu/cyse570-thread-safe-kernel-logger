#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "event.h"
#include "monitor.skel.h"

// Persistent socket batching parameters (64 events or 5 ms flush window)
#define MAX_IPC_BATCH 64
#define FLUSH_INTERVAL_NS 5000000ULL
#define INODE_REFRESH_NS 200000000ULL
#define MAX_LINE_LEN 1024
#define MAX_WATCHED_FILES 16

static volatile sig_atomic_t exiting = 0;
static char normalized_filter[MAX_FILENAME_LEN] = {0};
static const char *path_filter = NULL;
static const char *socket_path = NULL;
static int quiet_mode = 0;
static int legacy_ipc = 0;

// Persistent AF_UNIX stream state & batch queue
static int persistent_fd = -1;
static char batch_lines[MAX_IPC_BATCH][MAX_LINE_LEN];
static size_t batch_lens[MAX_IPC_BATCH];
static int batch_count = 0;
static unsigned long long batch_start_ns = 0;

// PHASE 4: watched audit artifacts for in-kernel inode tamper tripwire
struct watched_artifact {
    char path[MAX_FILENAME_LEN];
    unsigned int role;
    int active;
    struct inode_key current_key;
};

static struct watched_artifact watched_files[MAX_WATCHED_FILES];
static int watched_count = 0;
static int protected_inodes_fd = -1;
static unsigned int logger_pid = 0;

// PHASE 4: OpenSSL mTLS witness alert client state
static const char *witness_addr = NULL;
static const char *ca_cert_path = "certs/ca.crt";
static const char *client_cert_path = "certs/client.crt";
static const char *client_key_path = "certs/client.key";
static SSL_CTX *witness_ssl_ctx = NULL;

static unsigned long long userspace_seen = 0;
static unsigned long long daemon_ok = 0;
static unsigned long long daemon_fail = 0;
static unsigned long long batches_sent = 0;
static unsigned long long tamper_alerts_seen = 0;
static unsigned long long witness_alerts_ok = 0;
static unsigned long long witness_alerts_fail = 0;

// Stops the collector loop when Ctrl+C or SIGTERM is received
static void sig_handler(int sig) {
    (void)sig;
    exiting = 1;
}

static unsigned long long now_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

// Convert numeric syscall ID into the operation label expected by logger.c
static const char *op_to_str(unsigned int op) {
    switch (op) {
        case EVENT_OPENAT:
            return "OPENAT";
        case EVENT_UNLINKAT:
            return "UNLINKAT";
        case EVENT_RENAMEAT2:
            return "RENAMEAT2";
        default:
            return NULL;
    }
}

// PHASE 4: human-readable labels for protected artifact roles and tamper operations
static const char *role_to_str(unsigned int role) {
    switch (role) {
        case ROLE_LOG:
            return "LOG";
        case ROLE_CHECKPOINT:
            return "CHECKPOINT";
        case ROLE_KEY:
            return "KEY";
        case ROLE_WAL:
            return "WAL";
        default:
            return "UNKNOWN";
    }
}

static const char *alert_op_to_str(unsigned int alert_op) {
    switch (alert_op) {
        case ALERT_OP_OPEN:
            return "OPEN";
        case ALERT_OP_UNLINK:
            return "UNLINK";
        case ALERT_OP_RENAME:
            return "RENAME";
        default:
            return "UNKNOWN";
    }
}

// Replaces spaces, newlines, or pipe characters so the daemon/witness parser accepts tokens
static void sanitize_token(const char *src, char *dst, size_t dst_sz) {
    size_t i = 0;
    if (!src || src[0] == '\0') {
        snprintf(dst, dst_sz, "<empty>");
        return;
    }
    for (; src[i] != '\0' && i + 1 < dst_sz; i++) {
        char c = src[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '|')
            dst[i] = '_';
        else
            dst[i] = c;
    }
    dst[i] = '\0';
}

// Lexically normalize ".", "..", and duplicate "/" into a canonical absolute path
static void canonicalize_path(const char *raw, char *out, size_t out_sz) {
    if (!raw || raw[0] == '\0' || out_sz < 2) {
        if (out_sz > 0)
            out[0] = '\0';
        return;
    }

    char buf[1024];
    size_t raw_len = strnlen(raw, sizeof(buf) - 1);
    memcpy(buf, raw, raw_len);
    buf[raw_len] = '\0';

    int is_abs = (buf[0] == '/');
    const char *stack[128];
    int top = 0;

    char *p = buf;
    while (*p != '\0') {
        while (*p == '/')
            p++;
        if (*p == '\0')
            break;

        char *seg = p;
        while (*p != '\0' && *p != '/')
            p++;
        if (*p == '/')
            *p++ = '\0';

        if (strcmp(seg, ".") == 0) {
            continue;
        } else if (strcmp(seg, "..") == 0) {
            if (top > 0)
                top--;
        } else {
            if (top < 128)
                stack[top++] = seg;
        }
    }

    size_t pos = 0;
    if (is_abs)
        out[pos++] = '/';

    for (int i = 0; i < top; i++) {
        size_t slen = strlen(stack[i]);
        if (i > 0) {
            if (pos + 1 >= out_sz)
                break;
            out[pos++] = '/';
        }
        if (pos + slen >= out_sz)
            slen = (out_sz - 1) - pos;
        if (slen > 0) {
            memcpy(out + pos, stack[i], slen);
            pos += slen;
        }
    }

    if (pos == 0)
        out[pos++] = '/';
    out[pos] = '\0';
}

// Reconstruct full path from kernel-resolved base segments + relative filename, then canonicalize
static void build_canonical_path(const char *raw_path, unsigned int is_rel,
                                 const char segs[MAX_PATH_DEPTH][MAX_SEG_LEN],
                                 unsigned int depth, char *out, size_t out_sz) {
    if (!raw_path || raw_path[0] == '\0') {
        out[0] = '\0';
        return;
    }

    if (!is_rel) {
        canonicalize_path(raw_path, out, out_sz);
        return;
    }

    char combined[1024];
    size_t pos = 0;
    combined[pos++] = '/';

    if (depth > MAX_PATH_DEPTH)
        depth = MAX_PATH_DEPTH;

    for (int i = (int)depth - 1; i >= 0; i--) {
        size_t slen = strnlen(segs[i], MAX_SEG_LEN);
        if (slen == 0)
            continue;
        if (pos > 1 && pos + 1 < sizeof(combined))
            combined[pos++] = '/';
        if (pos + slen >= sizeof(combined) - 1)
            slen = (sizeof(combined) - 1) - pos;
        memcpy(combined + pos, segs[i], slen);
        pos += slen;
    }

    if (pos > 1 && pos + 1 < sizeof(combined))
        combined[pos++] = '/';

    size_t rlen = strnlen(raw_path, MAX_FILENAME_LEN);
    if (pos + rlen >= sizeof(combined) - 1)
        rlen = (sizeof(combined) - 1) - pos;
    memcpy(combined + pos, raw_path, rlen);
    pos += rlen;
    combined[pos] = '\0';

    canonicalize_path(combined, out, out_sz);
}

static int path_has_prefix(const char *path, const char *prefix, size_t len) {
    if (strncmp(path, prefix, len) != 0)
        return 0;
    if (len == 1 && prefix[0] == '/')
        return 1;
    return path[len] == '\0' || path[len] == '/';
}

// Check canonicalized source and destination paths against normalized --filter prefix
static int matches_filter(unsigned int op, const char *src_path, const char *dst_path) {
    if (!path_filter)
        return 1;

    size_t len = strlen(path_filter);
    if (path_has_prefix(src_path, path_filter, len))
        return 1;

    if (op == EVENT_RENAMEAT2 && path_has_prefix(dst_path, path_filter, len))
        return 1;

    return 0;
}

// PHASE 4: register an audit file path to be monitored by kernel inode (dev, ino)
static void add_watched_artifact(const char *path, unsigned int role) {
    if (!path || watched_count >= MAX_WATCHED_FILES)
        return;
    snprintf(watched_files[watched_count].path, MAX_FILENAME_LEN, "%s", path);
    watched_files[watched_count].role = role;
    watched_files[watched_count].active = 0;
    watched_files[watched_count].current_key.dev = 0;
    watched_files[watched_count].current_key.ino = 0;
    watched_count++;
}

// PHASE 4: stat() watched paths and sync current kernel MKDEV(major,minor)+ino into BPF map
// purpose: tracks newly created WAL/key files and atomic rename() checkpoint rotations
static void refresh_protected_inodes(void) {
    if (protected_inodes_fd < 0 || watched_count == 0)
        return;

    for (int i = 0; i < watched_count; i++) {
        struct stat st;
        if (stat(watched_files[i].path, &st) == 0) {
            unsigned long long kdev = ((unsigned long long)major(st.st_dev) << 20) |
                                      (unsigned long long)minor(st.st_dev);
            struct inode_key new_key = {
                .dev = kdev,
                .ino = (unsigned long long)st.st_ino
            };

            if (!watched_files[i].active ||
                watched_files[i].current_key.dev != new_key.dev ||
                watched_files[i].current_key.ino != new_key.ino) {
                if (watched_files[i].active)
                    bpf_map_delete_elem(protected_inodes_fd, &watched_files[i].current_key);

                unsigned int role = watched_files[i].role;
                if (bpf_map_update_elem(protected_inodes_fd, &new_key, &role, BPF_ANY) == 0) {
                    watched_files[i].current_key = new_key;
                    watched_files[i].active = 1;
                }
            }
        } else if (watched_files[i].active) {
            bpf_map_delete_elem(protected_inodes_fd, &watched_files[i].current_key);
            watched_files[i].active = 0;
        }
    }
}

// PHASE 4: initialize OpenSSL mTLS context for real-time tamper alert forwarding to witness
static int init_witness_ssl(void) {
    if (!witness_addr)
        return 0;

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    witness_ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!witness_ssl_ctx) {
        fprintf(stderr, "Failed to create OpenSSL client context\n");
        return -1;
    }

    SSL_CTX_set_min_proto_version(witness_ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(witness_ssl_ctx, SSL_VERIFY_PEER, NULL);

    if (SSL_CTX_load_verify_locations(witness_ssl_ctx, ca_cert_path, NULL) != 1) {
        fprintf(stderr, "Failed to load witness CA cert: %s\n", ca_cert_path);
        return -1;
    }
    if (SSL_CTX_use_certificate_file(witness_ssl_ctx, client_cert_path, SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "Failed to load client cert: %s\n", client_cert_path);
        return -1;
    }
    if (SSL_CTX_use_PrivateKey_file(witness_ssl_ctx, client_key_path, SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "Failed to load client key: %s\n", client_key_path);
        return -1;
    }
    if (SSL_CTX_check_private_key(witness_ssl_ctx) != 1) {
        fprintf(stderr, "Client private key does not match certificate\n");
        return -1;
    }
    return 0;
}

// PHASE 4: dispatch out-of-band mTLS tamper alert ("ALERT <ts> <pid> <uid> <comm> <role> <op>\n")
static int send_witness_alert(const struct event *e) {
    if (!witness_addr || !witness_ssl_ctx)
        return -1;

    char host[256];
    const char *colon = strrchr(witness_addr, ':');
    if (!colon || colon == witness_addr || *(colon + 1) == '\0')
        return -1;

    size_t hlen = (size_t)(colon - witness_addr);
    if (hlen >= sizeof(host))
        return -1;
    memcpy(host, witness_addr, hlen);
    host[hlen] = '\0';
    const char *port = colon + 1;

    struct addrinfo hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
        return -1;

    int sock = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0)
            continue;

        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0)
            break;
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);

    if (sock < 0)
        return -1;

    SSL *ssl = SSL_new(witness_ssl_ctx);
    if (!ssl) {
        close(sock);
        return -1;
    }
    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        close(sock);
        return -1;
    }

    char safe_comm[64];
    sanitize_token(e->comm, safe_comm, sizeof(safe_comm));

    char alert_msg[512];
    int n = snprintf(alert_msg, sizeof(alert_msg), "ALERT %llu %u %u %s %s %s\n",
                     e->timestamp_ns, e->pid, e->uid, safe_comm,
                     role_to_str(e->role), alert_op_to_str(e->alert_op));

    int ok = 0;
    if (n > 0 && (size_t)n < sizeof(alert_msg) && SSL_write(ssl, alert_msg, n) == n) {
        char resp[64] = {0};
        int r = SSL_read(ssl, resp, sizeof(resp) - 1);
        if (r > 0 && strncmp(resp, "ACK ALERT", 9) == 0)
            ok = 1;
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    return ok ? 0 : -1;
}

// Open or reuse persistent AF_UNIX stream connection to logger.sock
static int ensure_connected(void) {
    if (persistent_fd >= 0)
        return 0;
    if (!socket_path)
        return -1;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    persistent_fd = fd;
    return 0;
}

static void close_persistent_socket(void) {
    if (persistent_fd >= 0) {
        close(persistent_fd);
        persistent_fd = -1;
    }
}

// Handle partial scatter-gather writes cleanly across iovec buffers
static int writev_all(int fd, struct iovec *iov, int iovcnt) {
    int idx = 0;
    while (idx < iovcnt) {
        ssize_t n = writev(fd, &iov[idx], iovcnt - idx);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;

        size_t rem = (size_t)n;
        while (idx < iovcnt && rem >= iov[idx].iov_len) {
            rem -= iov[idx].iov_len;
            idx++;
        }
        if (idx < iovcnt && rem > 0) {
            iov[idx].iov_base = (char *)iov[idx].iov_base + rem;
            iov[idx].iov_len -= rem;
        }
    }
    return 0;
}

// Read newline-terminated ACK ("OK <count>\n") from persistent daemon stream
static int read_batch_ack(int fd, int expected_count) {
    char resp[64];
    size_t pos = 0;

    while (pos + 1 < sizeof(resp)) {
        ssize_t r = read(fd, resp + pos, 1);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        if (resp[pos] == '\n') {
            pos++;
            break;
        }
        pos++;
    }
    resp[pos] = '\0';

    if (strncmp(resp, "OK", 2) != 0)
        return -1;

    if (resp[2] == ' ') {
        int acked = atoi(resp + 3);
        if (acked != expected_count)
            return -1;
    }
    return 0;
}

// Transmit buffered batch via single writev() call with one-shot reconnect retry
static void flush_batch(void) {
    if (batch_count <= 0)
        return;

    int count = batch_count;
    char header[32];
    int hlen = snprintf(header, sizeof(header), "BATCH %d\n", count);
    if (hlen <= 0 || (size_t)hlen >= sizeof(header)) {
        daemon_fail += (unsigned long long)count;
        batch_count = 0;
        return;
    }

    int sent_ok = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (ensure_connected() != 0)
            break;

        struct iovec iov[MAX_IPC_BATCH + 1];
        iov[0].iov_base = header;
        iov[0].iov_len = (size_t)hlen;
        for (int i = 0; i < count; i++) {
            iov[i + 1].iov_base = batch_lines[i];
            iov[i + 1].iov_len = batch_lens[i];
        }

        if (writev_all(persistent_fd, iov, count + 1) == 0 &&
            read_batch_ack(persistent_fd, count) == 0) {
            sent_ok = 1;
            break;
        }

        close_persistent_socket();
    }

    if (sent_ok) {
        daemon_ok += (unsigned long long)count;
        batches_sent++;
    } else {
        daemon_fail += (unsigned long long)count;
    }
    batch_count = 0;
}

// Legacy per-event socket fallback (--legacy-ipc) for compatibility with Phase 3 logger
static int forward_single_legacy(const char *line, size_t len) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    if (write(fd, line, len) != (ssize_t)len) {
        close(fd);
        return -1;
    }

    char resp[32] = {0};
    ssize_t r = read(fd, resp, sizeof(resp) - 1);
    close(fd);
    return (r > 0 && strncmp(resp, "OK", 2) == 0) ? 0 : -1;
}

// Enqueue formatted 6-field event into batch buffer (or send legacy single event)
static void queue_event_for_daemon(const struct event *e, const char *op_name,
                                   const char *src_path, const char *dst_path) {
    char safe_src[MAX_FILENAME_LEN];
    char safe_dst[MAX_FILENAME_LEN];

    sanitize_token(src_path, safe_src, sizeof(safe_src));
    if (e->op == EVENT_RENAMEAT2)
        sanitize_token(dst_path, safe_dst, sizeof(safe_dst));
    else
        snprintf(safe_dst, sizeof(safe_dst), "-");

    char line[MAX_LINE_LEN];
    int n = snprintf(line, sizeof(line), "%u %u %llu %s %s %s\n",
                     e->pid, e->uid, e->timestamp_ns, op_name, safe_src, safe_dst);
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        daemon_fail++;
        return;
    }

    if (legacy_ipc) {
        if (forward_single_legacy(line, (size_t)n) == 0)
            daemon_ok++;
        else
            daemon_fail++;
        return;
    }

    if (batch_count == 0)
        batch_start_ns = now_monotonic_ns();

    memcpy(batch_lines[batch_count], line, (size_t)n + 1);
    batch_lens[batch_count] = (size_t)n;
    batch_count++;

    if (batch_count >= MAX_IPC_BATCH)
        flush_batch();
}

// Handle tamper alerts immediately and canonicalize/filter normal syscall events
static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    if (data_sz < sizeof(struct event))
        return 0;

    const struct event *e = data;

    // PHASE 4: high-priority inode tamper tripwire alerts bypass --filter and report immediately
    if (e->op == EVENT_TAMPER_ALERT) {
        tamper_alerts_seen++;
        fprintf(stderr,
                "[TAMPER ALERT] ts=%llu PID=%u UID=%u COMM=%-15s TARGET=%-10s OP=%-6s INO=%llu\n",
                e->timestamp_ns, e->pid, e->uid, e->comm,
                role_to_str(e->role), alert_op_to_str(e->alert_op), e->target_inode.ino);

        if (witness_addr) {
            if (send_witness_alert(e) == 0)
                witness_alerts_ok++;
            else
                witness_alerts_fail++;
        }
        return 0;
    }

    const char *op_name = op_to_str(e->op);
    if (!op_name)
        return 0;

    char canon_src[MAX_FILENAME_LEN];
    char canon_dst[MAX_FILENAME_LEN];

    build_canonical_path(e->filename, e->src_is_rel, e->src_segs, e->src_depth,
                         canon_src, sizeof(canon_src));
    if (e->op == EVENT_RENAMEAT2) {
        build_canonical_path(e->dest_filename, e->dst_is_rel, e->dst_segs, e->dst_depth,
                             canon_dst, sizeof(canon_dst));
    } else {
        canon_dst[0] = '\0';
    }

    if (!matches_filter(e->op, canon_src, canon_dst))
        return 0;

    userspace_seen++;
    if (!quiet_mode) {
        if (e->op == EVENT_RENAMEAT2) {
            printf("[%llu] OP=%-9s PID=%u UID=%u COMM=%-15s SRC=%s DST=%s\n",
                   e->timestamp_ns, op_name, e->pid, e->uid, e->comm,
                   canon_src, canon_dst);
        } else {
            printf("[%llu] OP=%-9s PID=%u UID=%u COMM=%-15s FILE=%s\n",
                   e->timestamp_ns, op_name, e->pid, e->uid, e->comm, canon_src);
        }
    }

    if (socket_path)
        queue_event_for_daemon(e, op_name, canon_src, canon_dst);

    return 0;
}

// Reads per-CPU kernel maps to report total captured, dropped, and tamper telemetry
static void print_kernel_stats(int stats_fd) {
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        return;

    unsigned long long values[ncpus];
    unsigned long long captured = 0, dropped = 0;
    unsigned int k0 = 0, k1 = 1;

    if (bpf_map_lookup_elem(stats_fd, &k0, values) == 0) {
        for (int i = 0; i < ncpus; i++)
            captured += values[i];
    }
    if (bpf_map_lookup_elem(stats_fd, &k1, values) == 0) {
        for (int i = 0; i < ncpus; i++)
            dropped += values[i];
    }

    printf("\n--- eBPF Ring Buffer Telemetry ---\n");
    printf("Kernel events captured  : %llu\n", captured);
    printf("Kernel events dropped   : %llu\n", dropped);
    printf("Userspace events matched: %llu\n", userspace_seen);
    if (socket_path) {
        printf("Daemon logged (OK)      : %llu\n", daemon_ok);
        printf("Daemon errors (FAIL)    : %llu\n", daemon_fail);
        if (!legacy_ipc)
            printf("IPC writev() batches    : %llu\n", batches_sent);
    }
    if (watched_count > 0 || tamper_alerts_seen > 0) {
        printf("Inode tamper alerts     : %llu\n", tamper_alerts_seen);
        if (witness_addr) {
            printf("Witness alerts (ACK)    : %llu\n", witness_alerts_ok);
            printf("Witness alerts (FAIL)   : %llu\n", witness_alerts_fail);
        }
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [--filter PREFIX] [--socket PATH] [--exclude-pid PID] [--quiet] [--legacy-ipc]\n"
            "          [--protect-dir DIR] [--protect-log PATH] [--protect-checkpoint PATH]\n"
            "          [--protect-key PATH] [--protect-wal PATH] [--logger-pid PID]\n"
            "          [--witness HOST:PORT] [--ca PATH] [--cert PATH] [--key PATH]\n",
            prog);
}

// Loads the eBPF program, attaches tracepoints + kprobes, and polls the ring buffer
int main(int argc, char **argv) {
    unsigned int extra_excludes[64];
    int exclude_count = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--filter") && i + 1 < argc) {
            canonicalize_path(argv[++i], normalized_filter, sizeof(normalized_filter));
            path_filter = normalized_filter;
        } else if (!strcmp(argv[i], "--socket") && i + 1 < argc) {
            socket_path = argv[++i];
        } else if (!strcmp(argv[i], "--exclude-pid") && i + 1 < argc && exclude_count < 63) {
            extra_excludes[exclude_count++] = (unsigned int)atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--logger-pid") && i + 1 < argc) {
            logger_pid = (unsigned int)atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--protect-dir") && i + 1 < argc) {
            const char *base = argv[++i];
            char pbuf[MAX_FILENAME_LEN];
            snprintf(pbuf, sizeof(pbuf), "%s/logs/events.log", base);
            add_watched_artifact(pbuf, ROLE_LOG);
            snprintf(pbuf, sizeof(pbuf), "%s/checkpoints/checkpoint.dat", base);
            add_watched_artifact(pbuf, ROLE_CHECKPOINT);
            snprintf(pbuf, sizeof(pbuf), "%s/checkpoints/secret.key", base);
            add_watched_artifact(pbuf, ROLE_KEY);
            snprintf(pbuf, sizeof(pbuf), "%s/logs/wal.log", base);
            add_watched_artifact(pbuf, ROLE_WAL);
        } else if (!strcmp(argv[i], "--protect-log") && i + 1 < argc) {
            add_watched_artifact(argv[++i], ROLE_LOG);
        } else if (!strcmp(argv[i], "--protect-checkpoint") && i + 1 < argc) {
            add_watched_artifact(argv[++i], ROLE_CHECKPOINT);
        } else if (!strcmp(argv[i], "--protect-key") && i + 1 < argc) {
            add_watched_artifact(argv[++i], ROLE_KEY);
        } else if (!strcmp(argv[i], "--protect-wal") && i + 1 < argc) {
            add_watched_artifact(argv[++i], ROLE_WAL);
        } else if (!strcmp(argv[i], "--witness") && i + 1 < argc) {
            witness_addr = argv[++i];
        } else if (!strcmp(argv[i], "--ca") && i + 1 < argc) {
            ca_cert_path = argv[++i];
        } else if (!strcmp(argv[i], "--cert") && i + 1 < argc) {
            client_cert_path = argv[++i];
        } else if (!strcmp(argv[i], "--key") && i + 1 < argc) {
            client_key_path = argv[++i];
        } else if (!strcmp(argv[i], "--quiet")) {
            quiet_mode = 1;
        } else if (!strcmp(argv[i], "--legacy-ipc")) {
            legacy_ipc = 1;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (witness_addr && init_witness_ssl() != 0)
        return 1;

    struct monitor_bpf *skel = monitor_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        if (witness_ssl_ctx)
            SSL_CTX_free(witness_ssl_ctx);
        return 1;
    }

    int excl_fd = bpf_map__fd(skel->maps.excluded_pids);
    unsigned int self_pid = (unsigned int)getpid();
    unsigned char one = 1;
    bpf_map_update_elem(excl_fd, &self_pid, &one, BPF_ANY);
    for (int i = 0; i < exclude_count; i++) {
        bpf_map_update_elem(excl_fd, &extra_excludes[i], &one, BPF_ANY);
    }

    if (logger_pid != 0) {
        unsigned int zero = 0;
        int auth_fd = bpf_map__fd(skel->maps.authorized_logger_pid);
        bpf_map_update_elem(auth_fd, &zero, &logger_pid, BPF_ANY);
    }

    protected_inodes_fd = bpf_map__fd(skel->maps.protected_inodes);
    refresh_protected_inodes();

    if (monitor_bpf__attach(skel) != 0) {
        fprintf(stderr, "Failed to attach BPF tracepoints/kprobes\n");
        monitor_bpf__destroy(skel);
        if (witness_ssl_ctx)
            SSL_CTX_free(witness_ssl_ctx);
        return 1;
    }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        monitor_bpf__destroy(skel);
        if (witness_ssl_ctx)
            SSL_CTX_free(witness_ssl_ctx);
        return 1;
    }

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    signal(SIGPIPE, SIG_IGN);

    printf("eBPF collector active (filter=%s, socket=%s, mode=%s, guarded_files=%d, witness=%s). Press Ctrl+C to stop...\n",
           path_filter ? path_filter : "ALL",
           socket_path ? socket_path : "NONE",
           legacy_ipc ? "legacy-single" : "persistent-writev",
           watched_count,
           witness_addr ? witness_addr : "NONE");

    unsigned long long last_inode_refresh_ns = now_monotonic_ns();

    while (!exiting) {
        int err = ring_buffer__poll(rb, 5);
        if (err == -EINTR)
            break;
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }

        unsigned long long now_ns = now_monotonic_ns();

        // Flush partial batch if 5 ms elapsed since first queued event
        if (socket_path && !legacy_ipc && batch_count > 0) {
            if (now_ns - batch_start_ns >= FLUSH_INTERVAL_NS)
                flush_batch();
        }

        // PHASE 4: periodically re-stat protected files to track atomic rename rotations
        if (watched_count > 0 && now_ns - last_inode_refresh_ns >= INODE_REFRESH_NS) {
            refresh_protected_inodes();
            last_inode_refresh_ns = now_ns;
        }
    }

    if (socket_path && !legacy_ipc && batch_count > 0)
        flush_batch();
    close_persistent_socket();

    print_kernel_stats(bpf_map__fd(skel->maps.stats));
    ring_buffer__free(rb);
    monitor_bpf__destroy(skel);
    if (witness_ssl_ctx)
        SSL_CTX_free(witness_ssl_ctx);
    return 0;
}
