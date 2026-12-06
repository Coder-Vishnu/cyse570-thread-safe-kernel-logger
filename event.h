#ifndef __EVENT_H
#define __EVENT_H

// Maximum lengths for captured file paths and process names
#define MAX_FILENAME_LEN 256
#define TASK_COMM_LEN 16

// CHANGED CODE: operation IDs for openat, unlinkat, and renameat2 syscalls
#define EVENT_OPENAT 1
#define EVENT_UNLINKAT 2
#define EVENT_RENAMEAT2 3

// Shared event structure passed from the kernel ring buffer to user space
struct event {
    unsigned long long timestamp_ns;
    unsigned int pid;
    unsigned int uid;
    // CHANGED CODE: include syscall type and destination path for rename events
    unsigned int op;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
    char dest_filename[MAX_FILENAME_LEN];
};

#endif
