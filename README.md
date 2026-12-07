# CYSE 570 Final Project: Thread-Safe Kernel Logging
**Team:** Manavi Kumar and Vishnu Venkatesan  
**Topic:** 7. Thread-Safe Kernel Logging (Audit integrity, tamper resistance)

## Project Overview
This project implements a thread-safe and tamper-evident audit logging system that tracks file activity in real time on Linux. A kernel-space eBPF program monitors `openat`, `unlinkat`, and `renameat2` system calls (as well as legacy x86_64 `unlink`, `rename`, and `renameat` variants normalized to `UNLINKAT` and `RENAMEAT2`) and captures the process ID, user ID, process name, kernel nanosecond timestamp, syscall type, and source/destination file paths. Events are transferred lock-free from the kernel to a single-writer user-space logging daemon through a 16 MB BPF ring buffer and Unix domain socket. The daemon caches verified state in memory, organizes records into a 10-field SHA-256 hash chain, signs periodic HMAC-SHA-256 checkpoints (every 100 events, every 1 second, or upon clean shutdown), pinpoints the first tampered entry during verification, and automatically saves a read-only (`0400`) copy of any tampered log under `logs/evidence/`.

## Repository Structure
- `event.h`: Shared event structure (`timestamp_ns`, `pid`, `uid`, `op`, `comm`, `filename`, `dest_filename`) and syscall operation constants (`EVENT_OPENAT`, `EVENT_UNLINKAT`, `EVENT_RENAMEAT2`) used across kernel eBPF code and user space.
- `monitor.bpf.c`: Kernel-space eBPF tracepoint hooks (`sys_enter_openat`, `sys_enter_unlinkat`, `sys_enter_renameat2`, plus x86_64 `unlink`/`rename`/`renameat` compatibility hooks) using a shared `submit_event()` helper, PID exclusion map, per-CPU capture/drop counters, and a lockless 16 MB `BPF_MAP_TYPE_RINGBUF`.
- `collector.c`: User-space `libbpf` consumer that reads ring-buffer events, filters source and destination paths, sanitizes delimiters, and forwards 6-field messages (`PID UID TIMESTAMP_NS OPERATION SOURCE_PATH DESTINATION_PATH`) to `logs/logger.sock`.
- `logger.c`: Single-writer user-space daemon performing startup verification, in-memory state caching, batched disk persistence and periodic HMAC-SHA-256 checkpoints (`100` events / `1 s` / clean shutdown), `flock()` mutual exclusion during verification, tamper localization, and automatic read-only evidence preservation in `logs/evidence/`.
- `stress_test.c`: Multi-threaded `pthreads` benchmark program generating concurrent `openat` workloads and reporting syscall burst throughput.
- `Makefile`: Single-command build pipeline generating `vmlinux.h`, eBPF bytecode (`monitor.bpf.o`), the `libbpf` skeleton (`monitor.skel.h`), and all user-space executables.

## Prerequisites
- **OS / Kernel:** Linux (Ubuntu 20.04 / 22.04 / 24.04) with kernel `>= 5.8` and BTF enabled (`/sys/kernel/btf/vmlinux`).
- **Packages:** `clang`, `llvm`, `bpftool` (`linux-tools-$(uname -r)`), `libbpf` (`>= 1.0`), `gcc`, `make`, `libssl-dev`, `libelf-dev`, and `zlib1g-dev`.

Install dependencies on Ubuntu:
```bash
sudo apt update
sudo apt install -y git clang llvm linux-tools-common linux-tools-$(uname -r) gcc make libssl-dev pkg-config libelf-dev zlib1g-dev
```

## Build Instructions
Compile the eBPF bytecode, skeleton header, and all user-space executables (`collector`, `logger`, and `stress_test`) from a clean state with:
```bash
make clean && make
```

## How to Run

### 1. Live Multi-Syscall Capture (`OPENAT`, `RENAMEAT2`, `UNLINKAT`) & Verification
Open three terminals in the project directory (`~/cyse570-thread-safe-kernel-logger`):

- **Terminal 1 (Reset state and start the single-writer logging daemon):**
  ```bash
  rm -rf logs checkpoints /tmp/cyse570_demo
  ./logger daemon
  ```

- **Terminal 2 (Start the eBPF collector connected to `logs/logger.sock`):**
  ```bash
  sudo ./collector --filter /tmp/cyse570_demo --socket logs/logger.sock --exclude-pid $(pgrep -x logger)
  ```
  *(Note: `--exclude-pid $(pgrep -x logger)` prevents the eBPF program from recursively logging the daemon's own file operations.)*

- **Terminal 3 (Trigger real open, read, rename, and delete syscalls):**
  ```bash
  mkdir -p /tmp/cyse570_demo
  touch /tmp/cyse570_demo/file1.txt
  cat /tmp/cyse570_demo/file1.txt
  mv /tmp/cyse570_demo/file1.txt /tmp/cyse570_demo/file2.txt
  rm /tmp/cyse570_demo/file2.txt
  ```

- **Stop Collector & Daemon Before Verifying (Required):**
  Running `./logger verify` while the daemon is active will print `Stop the daemon before verifying.` to prevent verifying unflushed batches.
  1. Press `Ctrl+C` in **Terminal 2** (`collector`) to view kernel capture/drop telemetry.
  2. Press `Ctrl+C` in **Terminal 1** (`logger daemon`) to flush remaining events and write the final HMAC checkpoint.

- **Terminal 3 (Verify the 10-field hash chain and inspect `logs/events.log`):**
  ```bash
  ./logger verify
  cat logs/events.log
  ```
  Expected verification output:
  ```text
  PASS: log hash chain and checkpoint verified
  Verified entries: 4
  ```

---

### 2. Multi-Threaded Concurrency Stress Test (1,000 – 20,000 Ops)
To evaluate high-concurrency capture and batched persistence with zero event loss across three terminals:

- **Terminal 1 (Clean reset and start daemon):**
  ```bash
  rm -rf logs checkpoints /tmp/cyse570_stress
  ./logger daemon
  ```

- **Terminal 2 (Start collector in quiet mode):**
  ```bash
  sudo ./collector --filter /tmp/cyse570_stress --socket logs/logger.sock --exclude-pid $(pgrep -x logger) --quiet
  ```

- **Terminal 3 (Run 10 concurrent threads × 1,000 operations = 10,000 events; use `2000` for 20,000 events):**
  ```bash
  ./stress_test /tmp/cyse570_stress 10 1000
  ```

- **Stop & Verify:**
  Wait ~2–5 seconds for the final batch to finish, press `Ctrl+C` in **Terminal 2** (confirm `Kernel events dropped : 0` and `Daemon errors (FAIL) : 0`), press `Ctrl+C` in **Terminal 1**, then run:
  ```bash
  ./logger verify
  ```
  Expected verification output:
  ```text
  PASS: log hash chain and checkpoint verified
  Verified entries: 10000
  ```

---

### 3. Tamper Detection, Localization & Read-Only Evidence Preservation Demo
With a verified `logs/events.log` from either test above (and the daemon stopped), simulate an unauthorized edit to entry `1` (or any sequence number) and run verification:

```bash
sed -i '1s|file1.txt|TAMPERED.txt|' logs/events.log
./logger verify
ls -la logs/evidence/
```
Expected output pinpointing the compromised entry and preserving a read-only (`0400`) forensic copy:
```text
Evidence preserved: logs/evidence/tampered_XXXXXX
FAIL: first inconsistent entry near sequence 1
```
*(You can also test entry deletion with `sed -i '2d' logs/events.log` or end deletion/truncation with `head -n 2 logs/events.log > logs/events.tmp && mv logs/events.tmp logs/events.log`, followed by `./logger verify`.)*

---

### 4. Cleanup Between Runs
Stop both processes with `Ctrl+C` and remove temporary runtime and test folders:
```bash
rm -rf logs checkpoints /tmp/cyse570_demo /tmp/cyse570_stress
```