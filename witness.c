// ENTIRELY NEW FILE FOR PHASE 4!!! 
//purpose: implements a separate TLS witness server that receives checkpoint records and tamper alerts from logger and collector. 

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <errno.h>
#include <limits.h>

//stores witness records separately from the main log.
#define WITNESS_LOG "witness_records.log"
#define PORT 9443

// saves received messages before sending an acknowledgment.
static int save_record(const char *msg) {
    FILE *f = fopen(WITNESS_LOG, "a");

    if (!f)
        return 0;

    int ok = fprintf(f, "%s\n", msg) >= 0;

    if (fflush(f) != 0)
        ok = 0;

    if (fsync(fileno(f)) != 0)
        ok = 0;

    if (fclose(f) != 0)
        ok = 0;

    return ok;
}

// reads a complete message from TLS connection
static int read_message(SSL *ssl, char *buf, size_t size) {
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

// PHASE 4 ADDITION: checks for duplicate or conflicting checkpoints.
static int check_record(const char *msg) {
    unsigned long long epoch, old_epoch;
    long first, last, old_first, old_last;
    long latest = 0;
    char hash[65], root[65];
    char old_hash[65], old_root[65];
    char line[2048], extra;

    if (sscanf(msg, "CHECKPOINT %llu %ld %ld %64[0-9a-f] %64[0-9a-f] %c",
               &epoch, &first, &last, hash, root, &extra) != 5 ||
        first < 1 || last < first || last - first >= 100 ||
        strlen(hash) != 64 || strlen(root) != 64 ||
        epoch != (unsigned long long)(last / 1000))
        return -1;

    FILE *f = fopen(WITNESS_LOG, "r");

    if (!f) {
        if (errno != ENOENT)
            return -1;

        return first == 1 ? 1 : -1;
    }

    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "CHECKPOINT ", 11) != 0)
            continue;

        if (sscanf(line, "CHECKPOINT %llu %ld %ld %64s %64s",
                   &old_epoch, &old_first, &old_last,
                   old_hash, old_root) != 5) {
            fclose(f);
            return -1;
        }

        // allow logger to resend a checkpoint that was already saved.
        if (first == old_first && last == old_last) {
            int same = epoch == old_epoch &&
                       strcmp(hash, old_hash) == 0 &&
                       strcmp(root, old_root) == 0;

            fclose(f);
            return same ? 0 : -1;
        }

        // reject checkpoints that overlap with saved history.
        if (first <= old_last && last >= old_first) {
            fclose(f);
            return -1;
        }

        if (old_last > latest)
            latest = old_last;
    }

    int ok = !ferror(f);
    fclose(f);

    return ok && latest < LONG_MAX && first == latest + 1 ? 1 : -1;
}

// Handles checkpoint records and collector tamper alerts
// Handles checkpoint records and collector tamper alerts
static void handle_client(SSL *ssl) {
    char buf[2048];

    if (!read_message(ssl, buf, sizeof(buf)))
        return;

    const char *response = "FAIL\n";

    if (strncmp(buf, "ALERT ", 6) == 0) {
        if (save_record(buf)) {
            printf("Tamper alert: %s\n", buf);
            response = "ACK ALERT\n";
        }
    } else if (strncmp(buf, "CHECKPOINT ", 11) == 0) {

        // PHASE 4 ADDITION: checks checkpoint history before saving.
        int result = check_record(buf);

        if (result < 0) {
            printf("ALERT: conflicting checkpoint rejected!!\n");
            response = "CONFLICT\n";
        } else if (result == 0) {
            response = "ACK CHECKPOINT\n";
        } else if (save_record(buf)) {
            printf("Checkpoint received: %s\n", buf);
            response = "ACK CHECKPOINT\n";
        }

    } else if (strcmp(buf, "LIST") == 0) {

        // PHASE 4 ADDITION: sends saved checkpoints back for verification.
        FILE *f = fopen(WITNESS_LOG, "r");

        if (!f && errno != ENOENT) {
            SSL_write(ssl, "FAIL\n", 5);
            return;
        }

        if (f) {
            char line[2048];

            while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, "CHECKPOINT ", 11) == 0) {
                    int len = (int)strlen(line);

                    if (SSL_write(ssl, line, len) != len) {
                        fclose(f);
                        return;
                    }
                }
            }

            int ok = !ferror(f);
            fclose(f);

            if (!ok)
                return;
        }

        SSL_write(ssl, "END\n", 4);
        return;
    }

    fflush(stdout);

    SSL_write(ssl, response, strlen(response));
}

int main(int argc, char **argv) {
    int port = PORT;

    if (argc == 2)
        port = atoi(argv[1]);

    if (port <= 0 || port > 65535)
        return 1;

    umask(077);
    signal(SIGPIPE, SIG_IGN);

    //requires certificates from both the server and client
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());

    if (!ctx)
        return 1;

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    SSL_CTX_set_verify(ctx,
                       SSL_VERIFY_PEER |
                       SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL);

    if (SSL_CTX_load_verify_locations(
            ctx, "certs/ca.crt", NULL) != 1 ||
        SSL_CTX_use_certificate_file(
            ctx, "certs/witness.crt",
            SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            ctx, "certs/witness.key",
            SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {

        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }

    // listens for incoming witness connections!!
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0) {
        SSL_CTX_free(ctx);
        return 1;
    }

    int reuse = 1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
               &reuse, sizeof(reuse));

    struct sockaddr_in addr = {0};

    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(fd, (struct sockaddr *)&addr,
             sizeof(addr)) != 0 ||
        listen(fd, 16) != 0) {

        perror("Witness socket");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("Witness running on port %d\n", port);
    fflush(stdout);

    // Receives authenticated messages from logger and collector.
    while (1) {
        int client = accept(fd, NULL, NULL);

        if (client < 0)
            continue;

        SSL *ssl = SSL_new(ctx);

        if (!ssl) {
            close(client);
            continue;
        }

        SSL_set_fd(ssl, client);

        if (SSL_accept(ssl) == 1) {
            handle_client(ssl);
            SSL_shutdown(ssl);
        }

        SSL_free(ssl);
        close(client);
    }

    close(fd);
    SSL_CTX_free(ctx);

    return 0;
}