#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>

// Arguments passed to each concurrent worker thread
struct worker_args {
    int tid;
    int ops;
    int relative_mode;
    int dirfd;
    const char *dir;
    pthread_barrier_t *barrier;
    long success;
    long failed;
};

// Opens and closes files repeatedly after waiting at the start barrier
static void *worker(void *arg) {
    struct worker_args *w = (struct worker_args *)arg;
    char path[512];

    pthread_barrier_wait(w->barrier);

    for (int i = 0; i < w->ops; i++) {
        int fd;
        if (w->relative_mode) {
            // PHASE 4: exercise in-kernel CO-RE dirfd dentry resolution under concurrency
            snprintf(path, sizeof(path), "t%d_op%d.txt", w->tid, i);
            fd = openat(w->dirfd, path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        } else {
            snprintf(path, sizeof(path), "%s/t%d_op%d.txt", w->dir, w->tid, i);
            fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        }

        if (fd >= 0) {
            close(fd);
            w->success++;
        } else {
            w->failed++;
        }
    }
    return NULL;
}

// PHASE 4: automated 6-step relative-path & dirfd filter-evasion test suite
static int run_evasion_suite(const char *base_dir) {
    char sub_a[512], sub_b[512], orig_cwd[512];
    if (!getcwd(orig_cwd, sizeof(orig_cwd)))
        snprintf(orig_cwd, sizeof(orig_cwd), "/tmp");

    mkdir(base_dir, 0755);
    snprintf(sub_a, sizeof(sub_a), "%s/sub_a", base_dir);
    snprintf(sub_b, sizeof(sub_b), "%s/sub_b", base_dir);
    mkdir(sub_a, 0755);
    mkdir(sub_b, 0755);

    char abs_base[1024];
    char *rp = realpath(base_dir, NULL);
    if (rp) {
        snprintf(abs_base, sizeof(abs_base), "%s", rp);
        free(rp);
    } else {
        snprintf(abs_base, sizeof(abs_base), "%s", base_dir);
    }

    printf("--- Phase 4 Relative & dirfd Evasion Suite ---\n");
    printf("Target root: %s\n\n", abs_base);

    // 1. AT_FDCWD relative openat() after chdir()
    if (chdir(sub_a) != 0) {
        perror("chdir(sub_a)");
        return 1;
    }
    int fd1 = openat(AT_FDCWD, "rel_cwd.txt", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd1 >= 0)
        close(fd1);
    printf("[1] OPENAT (AT_FDCWD relative)  -> expected: %s/sub_a/rel_cwd.txt\n", abs_base);

    // 2. Parent traversal ("../") openat()
    int fd2 = openat(AT_FDCWD, "../sub_b/../sub_a/rel_cwd.txt", O_RDONLY);
    if (fd2 >= 0)
        close(fd2);
    printf("[2] OPENAT (.. traversal)       -> expected: %s/sub_a/rel_cwd.txt\n", abs_base);

    if (chdir(orig_cwd) != 0) {
        perror("chdir(orig_cwd)");
    }

    // 3. Explicit dirfd openat()
    int dfd_b = open(sub_b, O_RDONLY | O_DIRECTORY);
    int dfd_a = open(sub_a, O_RDONLY | O_DIRECTORY);
    if (dfd_b < 0 || dfd_a < 0) {
        perror("open(dirfd)");
        if (dfd_b >= 0) close(dfd_b);
        if (dfd_a >= 0) close(dfd_a);
        return 1;
    }

    int fd3 = openat(dfd_b, "via_dirfd.txt", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd3 >= 0)
        close(fd3);
    printf("[3] OPENAT (explicit dirfd)     -> expected: %s/sub_b/via_dirfd.txt\n", abs_base);

    // 4. Cross-dirfd renameat2() with relative traversal destination
    if (renameat2(dfd_b, "via_dirfd.txt", dfd_a, "../sub_a/renamed_dirfd.txt", 0) != 0)
        perror("renameat2");
    printf("[4] RENAMEAT2 (dual dirfd)      -> expected: %s/sub_b/via_dirfd.txt -> %s/sub_a/renamed_dirfd.txt\n",
           abs_base, abs_base);

    // 5. Explicit dirfd unlinkat() with traversal
    if (unlinkat(dfd_a, "../sub_a/renamed_dirfd.txt", 0) != 0)
        perror("unlinkat(renamed_dirfd.txt)");
    printf("[5] UNLINKAT (dirfd + ..)       -> expected: %s/sub_a/renamed_dirfd.txt\n", abs_base);

    // 6. Explicit dirfd unlinkat() cleanup of rel_cwd.txt
    if (unlinkat(dfd_a, "rel_cwd.txt", 0) != 0)
        perror("unlinkat(rel_cwd.txt)");
    printf("[6] UNLINKAT (dirfd relative)   -> expected: %s/sub_a/rel_cwd.txt\n", abs_base);

    close(dfd_a);
    close(dfd_b);
    rmdir(sub_a);
    rmdir(sub_b);
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s <target_dir> <num_threads> <ops_per_thread> [--relative]\n"
            "  %s <target_dir> --evasion\n",
            prog, prog);
}

// Creates multiple threads to test concurrent file access or runs the Phase 4 evasion suite
int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[2], "--evasion") == 0) {
        return run_evasion_suite(argv[1]);
    }

    if (argc < 4 || argc > 5) {
        print_usage(argv[0]);
        return 1;
    }

    int relative_mode = 0;
    if (argc == 5) {
        if (strcmp(argv[4], "--relative") == 0) {
            relative_mode = 1;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    const char *dir = argv[1];
    int num_threads = atoi(argv[2]);
    int ops_per_thread = atoi(argv[3]);

    if (num_threads <= 0 || ops_per_thread <= 0) {
        fprintf(stderr, "Threads and ops_per_thread must be > 0\n");
        return 1;
    }

    mkdir(dir, 0755);

    int shared_dirfd = -1;
    if (relative_mode) {
        shared_dirfd = open(dir, O_RDONLY | O_DIRECTORY);
        if (shared_dirfd < 0) {
            perror("open(target_dir)");
            return 1;
        }
    }

    pthread_t *threads = calloc((size_t)num_threads, sizeof(pthread_t));
    struct worker_args *args = calloc((size_t)num_threads, sizeof(struct worker_args));
    pthread_barrier_t barrier;
    pthread_barrier_init(&barrier, NULL, (unsigned int)num_threads + 1);

    for (int i = 0; i < num_threads; i++) {
        args[i].tid = i;
        args[i].ops = ops_per_thread;
        args[i].relative_mode = relative_mode;
        args[i].dirfd = shared_dirfd;
        args[i].dir = dir;
        args[i].barrier = &barrier;
        pthread_create(&threads[i], NULL, worker, &args[i]);
    }

    struct timespec t0, t1;
    pthread_barrier_wait(&barrier);
    clock_gettime(CLOCK_MONOTONIC, &t0);

    long total_ok = 0, total_fail = 0;
    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
        total_ok += args[i].success;
        total_fail += args[i].failed;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);

    if (shared_dirfd >= 0)
        close(shared_dirfd);

    double elapsed = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    double ops_sec = elapsed > 0 ? total_ok / elapsed : 0.0;

    printf("--- Concurrency Stress Test Results (%s) ---\n",
           relative_mode ? "dirfd-relative" : "absolute-path");
    printf("Threads            : %d\n", num_threads);
    printf("Total openat ops   : %ld (failed: %ld)\n", total_ok, total_fail);
    printf("Elapsed time       : %.4f s\n", elapsed);
    printf("Throughput         : %.2f ops/sec\n", ops_sec);

    pthread_barrier_destroy(&barrier);
    free(threads);
    free(args);
    return 0;
}
