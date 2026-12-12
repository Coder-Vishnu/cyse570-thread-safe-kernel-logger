#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "event.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Kernel constants & container_of helper for mount-boundary dentry walking
#define AT_FDCWD (-100)
#define MAX_FD_INDEX 1024

// PHASE 4: file open access/modification flags (matching Linux uapi/asm-generic/fcntl.h)
#define LINUX_O_ACCMODE 00000003
#define LINUX_O_RDONLY  00000000
#define LINUX_O_TRUNC   00001000
#define LINUX_O_APPEND  00002000

#ifndef offsetof
#define offsetof(TYPE, MEMBER) __builtin_offsetof(TYPE, MEMBER)
#endif

#ifndef container_of
#define container_of(ptr, type, member) ({                      \
    const typeof(((type *)0)->member) *__mptr = (ptr);          \
    (type *)((char *)__mptr - offsetof(type, member));          \
})
#endif

// Lockless 32 MB ring buffer for sending syscall and tamper alert events to user space
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 32 * 1024 * 1024);
} events SEC(".maps");

// Set of PIDs to ignore for regular syscall tracing so collector/logger do not self-log
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, u32);
    __type(value, u8);
} excluded_pids SEC(".maps");

// PHASE 4: protected audit artifact inodes -> role (ROLE_LOG, ROLE_CHECKPOINT, ROLE_KEY, ROLE_WAL)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct inode_key);
    __type(value, u32);
} protected_inodes SEC(".maps");

// PHASE 4: single authorized logger daemon PID exempted from write alerts on protected inodes
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} authorized_logger_pid SEC(".maps");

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

// Resolve AT_FDCWD or explicit dirfd base directory via bounded CO-RE dentry walk
static __always_inline u32 resolve_base_dir(s32 dfd, char segs[MAX_PATH_DEPTH][MAX_SEG_LEN]) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct dentry *dentry = NULL;
    struct vfsmount *vfsmnt = NULL;

    if (!task)
        return 0;

    if (dfd == AT_FDCWD) {
        struct fs_struct *fs = BPF_CORE_READ(task, fs);
        if (!fs)
            return 0;
        dentry = BPF_CORE_READ(fs, pwd.dentry);
        vfsmnt = BPF_CORE_READ(fs, pwd.mnt);
    } else if (dfd >= 0) {
        struct files_struct *files = BPF_CORE_READ(task, files);
        if (!files)
            return 0;
        struct fdtable *fdt = BPF_CORE_READ(files, fdt);
        if (!fdt)
            return 0;
        u32 max_fds = BPF_CORE_READ(fdt, max_fds);
        u32 ufd = (u32)dfd;
        if (ufd >= max_fds || ufd >= MAX_FD_INDEX)
            return 0;
        struct file **fd_array = BPF_CORE_READ(fdt, fd);
        if (!fd_array)
            return 0;
        struct file *f = NULL;
        if (bpf_probe_read_kernel(&f, sizeof(f), fd_array + ufd) != 0 || !f)
            return 0;
        dentry = BPF_CORE_READ(f, f_path.dentry);
        vfsmnt = BPF_CORE_READ(f, f_path.mnt);
    } else {
        return 0;
    }

    if (!dentry || !vfsmnt)
        return 0;

    struct dentry *mnt_root = BPF_CORE_READ(vfsmnt, mnt_root);
    struct mount *mnt = container_of(vfsmnt, struct mount, mnt);
    u32 depth = 0;

    for (int i = 0; i < MAX_PATH_DEPTH; i++) {
        if (!dentry)
            break;

        struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
        if (dentry == mnt_root || dentry == parent) {
            struct mount *mnt_parent = BPF_CORE_READ(mnt, mnt_parent);
            if (!mnt_parent || mnt == mnt_parent)
                break;
            dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
            mnt = mnt_parent;
            vfsmnt = &mnt->mnt;
            mnt_root = BPF_CORE_READ(vfsmnt, mnt_root);
            if (!dentry)
                break;
            parent = BPF_CORE_READ(dentry, d_parent);
            if (dentry == mnt_root || dentry == parent)
                break;
        }

        const unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
        segs[i][0] = '\0';
        if (name)
            bpf_probe_read_kernel_str(segs[i], MAX_SEG_LEN, name);
        depth++;
        dentry = parent;
    }

    return depth;
}

// Shared helper to populate and submit file syscall events to the ring buffer
static __always_inline int submit_event(u32 op, s32 src_dfd, const char *src_ptr,
                                        s32 dst_dfd, const char *dst_ptr) {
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

    e->dirfd = src_dfd;
    e->newdfd = dst_dfd;
    e->src_is_rel = 0;
    e->dst_is_rel = 0;
    e->src_depth = 0;
    e->dst_depth = 0;
    e->target_inode.dev = 0;
    e->target_inode.ino = 0;
    e->alert_op = 0;
    e->role = ROLE_NONE;

    e->filename[0] = '\0';
    if (src_ptr) {
        bpf_probe_read_user_str(&e->filename, sizeof(e->filename), src_ptr);
        if (e->filename[0] != '\0' && e->filename[0] != '/') {
            e->src_is_rel = 1;
            e->src_depth = resolve_base_dir(src_dfd, e->src_segs);
        }
    }

    e->dest_filename[0] = '\0';
    if (dst_ptr) {
        bpf_probe_read_user_str(&e->dest_filename, sizeof(e->dest_filename), dst_ptr);
        if (e->dest_filename[0] != '\0' && e->dest_filename[0] != '/') {
            e->dst_is_rel = 1;
            e->dst_depth = resolve_base_dir(dst_dfd, e->dst_segs);
        }
    }

    bpf_ringbuf_submit(e, 0);
    bump_stat(0);
    return 0;
}

// PHASE 4: check whether an inode operation violates audit artifact protection and emit alert
static __always_inline int check_and_emit_tamper(struct inode *inode, u32 alert_op,
                                                 bool is_open, u32 f_flags) {
    if (!inode)
        return 0;

    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb)
        return 0;

    struct inode_key key = {};
    key.dev = (u64)BPF_CORE_READ(sb, s_dev);
    key.ino = (u64)BPF_CORE_READ(inode, i_ino);

    u32 *role_ptr = bpf_map_lookup_elem(&protected_inodes, &key);
    if (!role_ptr || *role_ptr == ROLE_NONE)
        return 0;

    u32 role = *role_ptr;
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;

    // Exempt only the single authorized logger daemon PID
    u32 zero = 0;
    u32 *auth_pid = bpf_map_lookup_elem(&authorized_logger_pid, &zero);
    if (auth_pid && *auth_pid != 0 && *auth_pid == pid)
        return 0;

    if (is_open) {
        // Any read or write access to secret.key is a tamper/exfiltration violation;
        // for log/checkpoint/WAL files, allow read-only verification but alert on write/trunc/append
        if (role != ROLE_KEY) {
            u32 acc = f_flags & LINUX_O_ACCMODE;
            bool is_write = (acc != LINUX_O_RDONLY) ||
                            ((f_flags & (LINUX_O_TRUNC | LINUX_O_APPEND)) != 0);
            if (!is_write)
                return 0;
        }
    }

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bump_stat(1);
        return 0;
    }

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid;
    e->uid = (u32)bpf_get_current_uid_gid();
    e->op = EVENT_TAMPER_ALERT;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    e->filename[0] = '\0';
    e->dest_filename[0] = '\0';
    e->dirfd = 0;
    e->newdfd = 0;
    e->src_is_rel = 0;
    e->dst_is_rel = 0;
    e->src_depth = 0;
    e->dst_depth = 0;

    e->target_inode = key;
    e->alert_op = alert_op;
    e->role = role;

    bpf_ringbuf_submit(e, 0);
    bump_stat(0);
    return 0;
}

// PHASE 4: kprobe tripwires guarding protected audit inodes against hardlink/direct tampering
SEC("kprobe/security_file_open")
int BPF_KPROBE(kp_security_file_open, struct file *file) {
    if (!file)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    u32 f_flags = BPF_CORE_READ(file, f_flags);
    return check_and_emit_tamper(inode, ALERT_OP_OPEN, true, f_flags);
}

SEC("kprobe/security_inode_unlink")
int BPF_KPROBE(kp_security_inode_unlink, struct inode *dir, struct dentry *dentry) {
    (void)dir;
    if (!dentry)
        return 0;
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    return check_and_emit_tamper(inode, ALERT_OP_UNLINK, false, 0);
}

SEC("kprobe/security_inode_rename")
int BPF_KPROBE(kp_security_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
               struct inode *new_dir, struct dentry *new_dentry, unsigned int flags) {
    (void)old_dir;
    (void)new_dir;
    (void)flags;
    if (old_dentry) {
        struct inode *old_inode = BPF_CORE_READ(old_dentry, d_inode);
        check_and_emit_tamper(old_inode, ALERT_OP_RENAME, false, 0);
    }
    if (new_dentry) {
        struct inode *new_inode = BPF_CORE_READ(new_dentry, d_inode);
        check_and_emit_tamper(new_inode, ALERT_OP_RENAME, false, 0);
    }
    return 0;
}

// Capture file-open syscalls along with dirfd (args[0])
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
    s32 dfd = (s32)ctx->args[0];
    const char *filename_ptr = (const char *)ctx->args[1];
    return submit_event(EVENT_OPENAT, dfd, filename_ptr, AT_FDCWD, NULL);
}

// Capture file-deletion attempts (unlinkat) along with dirfd (args[0])
SEC("tracepoint/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx) {
    s32 dfd = (s32)ctx->args[0];
    const char *filename_ptr = (const char *)ctx->args[1];
    return submit_event(EVENT_UNLINKAT, dfd, filename_ptr, AT_FDCWD, NULL);
}

// Capture file-renaming attempts (renameat2) with both olddfd (args[0]) and newdfd (args[2])
SEC("tracepoint/syscalls/sys_enter_renameat2")
int handle_renameat2(struct trace_event_raw_sys_enter *ctx) {
    s32 olddfd = (s32)ctx->args[0];
    const char *oldname_ptr = (const char *)ctx->args[1];
    s32 newdfd = (s32)ctx->args[2];
    const char *newname_ptr = (const char *)ctx->args[3];
    return submit_event(EVENT_RENAMEAT2, olddfd, oldname_ptr, newdfd, newname_ptr);
}

// Support legacy x86_64 unlink/rename syscalls normalized to UNLINKAT and RENAMEAT2
#if defined(__TARGET_ARCH_x86)
SEC("tracepoint/syscalls/sys_enter_unlink")
int handle_unlink(struct trace_event_raw_sys_enter *ctx) {
    const char *filename_ptr = (const char *)ctx->args[0];
    return submit_event(EVENT_UNLINKAT, AT_FDCWD, filename_ptr, AT_FDCWD, NULL);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int handle_renameat(struct trace_event_raw_sys_enter *ctx) {
    s32 olddfd = (s32)ctx->args[0];
    const char *oldname_ptr = (const char *)ctx->args[1];
    s32 newdfd = (s32)ctx->args[2];
    const char *newname_ptr = (const char *)ctx->args[3];
    return submit_event(EVENT_RENAMEAT2, olddfd, oldname_ptr, newdfd, newname_ptr);
}

SEC("tracepoint/syscalls/sys_enter_rename")
int handle_rename(struct trace_event_raw_sys_enter *ctx) {
    const char *oldname_ptr = (const char *)ctx->args[0];
    const char *newname_ptr = (const char *)ctx->args[1];
    return submit_event(EVENT_RENAMEAT2, AT_FDCWD, oldname_ptr, AT_FDCWD, newname_ptr);
}
#endif
