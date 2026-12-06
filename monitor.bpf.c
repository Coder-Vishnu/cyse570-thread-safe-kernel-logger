#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "event.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// CHANGED CODE: increase lockless ring buffer from 2 MB to 16 MB
// purpose: prevents kernel drops under 10k-20k bursts after expanding struct event with dest_filename
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

// Set of PIDs to ignore so the collector and logger do not log themselves
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, u32);
    __type(value, u8);
} excluded_pids SEC(".maps");

// Per-CPU counters tracking captured events (index 0) and dropped events (index 1)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, u32);
    __type(value, u64);
} stats SEC(".maps");

// Updates the captured or dropped event counter
static __always_inline void bump_stat(u32 idx) {
    u64 *val = bpf_map_lookup_elem(&stats, &idx);
    if (val)
        __sync_fetch_and_add(val, 1);
}

// CHANGED CODE: shared helper to populate and submit file syscall events to the ring buffer
// purpose: avoids duplicating ring buffer logic across open, delete, and rename tracepoints
static __always_inline int submit_event(u32 op, const char *src_ptr, const char *dst_ptr) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;

    if (bpf_map_lookup_elem(&excluded_pids, &pid))
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bump_stat(1);
        return 0;
    }

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid;
    e->uid = (u32)bpf_get_current_uid_gid();
    e->op = op;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // read the primary file path from user space
    e->filename[0] = '\0';
    if (src_ptr)
        bpf_probe_read_user_str(&e->filename, sizeof(e->filename), src_ptr);

    // only rename syscalls include a destination path
    e->dest_filename[0] = '\0';
    if (dst_ptr)
        bpf_probe_read_user_str(&e->dest_filename, sizeof(e->dest_filename), dst_ptr);

    bpf_ringbuf_submit(e, 0);
    bump_stat(0);
    return 0;
}

// CHANGED CODE: capture file-open syscalls using the shared submit helper
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
    const char *filename_ptr = (const char *)ctx->args[1];
    return submit_event(EVENT_OPENAT, filename_ptr, NULL);
}

// CHANGED CODE: capture file-deletion attempts (unlinkat)
SEC("tracepoint/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx) {
    const char *filename_ptr = (const char *)ctx->args[1];
    return submit_event(EVENT_UNLINKAT, filename_ptr, NULL);
}

// CHANGED CODE: capture file-renaming attempts (renameat2) with source and destination paths
SEC("tracepoint/syscalls/sys_enter_renameat2")
int handle_renameat2(struct trace_event_raw_sys_enter *ctx) {
    const char *oldname_ptr = (const char *)ctx->args[1];
    const char *newname_ptr = (const char *)ctx->args[3];
    return submit_event(EVENT_RENAMEAT2, oldname_ptr, newname_ptr);
}

// CHANGED CODE: support legacy x86_64 unlink/rename syscalls used by some Linux tools (like mv)
// purpose: normalize them to UNLINKAT and RENAMEAT2 so the daemon logs all delete/rename attempts
#if defined(__TARGET_ARCH_x86)
SEC("tracepoint/syscalls/sys_enter_unlink")
int handle_unlink(struct trace_event_raw_sys_enter *ctx) {
    const char *filename_ptr = (const char *)ctx->args[0];
    return submit_event(EVENT_UNLINKAT, filename_ptr, NULL);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int handle_renameat(struct trace_event_raw_sys_enter *ctx) {
    const char *oldname_ptr = (const char *)ctx->args[1];
    const char *newname_ptr = (const char *)ctx->args[3];
    return submit_event(EVENT_RENAMEAT2, oldname_ptr, newname_ptr);
}

SEC("tracepoint/syscalls/sys_enter_rename")
int handle_rename(struct trace_event_raw_sys_enter *ctx) {
    const char *oldname_ptr = (const char *)ctx->args[0];
    const char *newname_ptr = (const char *)ctx->args[1];
    return submit_event(EVENT_RENAMEAT2, oldname_ptr, newname_ptr);
}
#endif
