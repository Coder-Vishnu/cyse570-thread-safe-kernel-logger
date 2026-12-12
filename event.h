#ifndef __EVENT_H
#define __EVENT_H

// Maximum lengths for captured file paths and process names
#define MAX_FILENAME_LEN 256
#define TASK_COMM_LEN 16

// PHASE 4: bounded kernel dentry-walk dimensions (verifier-safe on Linux 5.15)
#define MAX_PATH_DEPTH 10
#define MAX_SEG_LEN 48

// Operation IDs for openat, unlinkat, renameat2, and real-time tamper alerts
#define EVENT_OPENAT 1
#define EVENT_UNLINKAT 2
#define EVENT_RENAMEAT2 3
// PHASE 4: high-priority kernel inode tamper tripwire event
#define EVENT_TAMPER_ALERT 4

// PHASE 4: protected artifact roles for the eBPF inode tamper tripwire
#define ROLE_NONE 0
#define ROLE_LOG 1
#define ROLE_CHECKPOINT 2
#define ROLE_KEY 3
#define ROLE_WAL 4

// PHASE 4: tamper alert operation types
#define ALERT_OP_OPEN 1
#define ALERT_OP_UNLINK 2
#define ALERT_OP_RENAME 3

// PHASE 4: unique kernel inode key (kernel s_dev + inode number)
struct inode_key {
    unsigned long long dev;
    unsigned long long ino;
};

// Shared event structure passed from the kernel ring buffer to user space
struct event {
    unsigned long long timestamp_ns;
    unsigned int pid;
    unsigned int uid;
    unsigned int op;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
    char dest_filename[MAX_FILENAME_LEN];

    // PHASE 4: in-kernel dirfd/CWD for relative paths
    int dirfd;
    int newdfd;
    unsigned int src_is_rel;
    unsigned int dst_is_rel;
    unsigned int src_depth;
    unsigned int dst_depth;
    char src_segs[MAX_PATH_DEPTH][MAX_SEG_LEN];
    char dst_segs[MAX_PATH_DEPTH][MAX_SEG_LEN];

    // PHASE 4: inode tamper tripwire metadata (populated for EVENT_TAMPER_ALERT)
    struct inode_key target_inode;
    unsigned int alert_op;
    unsigned int role;
};

#endif
