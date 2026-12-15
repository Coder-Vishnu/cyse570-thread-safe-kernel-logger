# CYSE 570 Final Project: Thread-Safe Kernel Logging

**Team:** Manavi Kumar and Vishnu Venkatesan  
**Topic:** 7. Thread-Safe Kernel Logging (Audit integrity, tamper resistance)

## Project Overview

Our project implements a thread-safe and tamper-evident logging system that monitors file activity on Linux using eBPF. The system captures process IDs, user IDs, kernel timestamps, syscall types, and file paths for `openat`, `unlinkat`, and `renameat2` operations.

Events are transferred through a 32 MB BPF ring buffer and a Unix domain socket to the logging daemon. The daemon uses a SHA-256 hash chain and generates HMAC-SHA-256 checkpoints every 100 events, every second, or when the daemon shuts down normally.

For the final phase, we added persistent batched socket connections, write-ahead logging (WAL), crash recovery, key rotation every 1,000 events, Merkle proofs, and a TLS witness server. These additions improve logging efficiency, allow recovery after a crash, and help detect changes to previously recorded events.

## Repository Structure

- `event.h`: Shared event structure and syscall constants.
- `monitor.bpf.c`: Captures file-related system calls using eBPF.
- `collector.c`: Collects, filters, and sends kernel events to the logger in batches.
- `logger.c`: Handles event logging, hash chaining, checkpoints, WAL recovery, key rotation, Merkle proofs, witness communication, and tamper detection.
- `witness.c`: Stores checkpoints and Merkle roots through mutual TLS and rejects conflicting records.
- `stress_test.c`: Generates concurrent file operations to test logging performance.
- `Makefile`: Builds the project and generates TLS certificates.
- `.gitignore`: Excludes generated files, logs, checkpoints, and certificates.

## Prerequisites

Linux with kernel `>= 5.8`, BTF enabled, and `libbpf >= 1.0`.

Install the required dependencies on Ubuntu:

```bash
sudo apt update
sudo apt install -y git clang llvm linux-tools-common linux-tools-$(uname -r) gcc make libssl-dev pkg-config libelf-dev zlib1g-dev openssl
```

## Build Instructions

Build the project and generate TLS certificates:

```bash
make clean && make
make certs
```

To build only the logger and witness:

```bash
make logger witness
```

## How to Run

### 1. Live Multi-Syscall Capture

**Terminal 1 — Start the witness:**

```bash
./witness
```

**Terminal 2 — Start the logger:**

```bash
./logger daemon
```

**Terminal 3 — Start the collector:**

```bash
sudo ./collector --filter /tmp/cyse570_demo --socket logs/logger.sock --exclude-pid $(pgrep -x logger)
```

**Terminal 4 — Generate file activity:**

```bash
mkdir -p /tmp/cyse570_demo
touch /tmp/cyse570_demo/file1.txt
cat /tmp/cyse570_demo/file1.txt
mv /tmp/cyse570_demo/file1.txt /tmp/cyse570_demo/file2.txt
rm /tmp/cyse570_demo/file2.txt
```

Stop the collector first, followed by the logger using `Ctrl+C`. Keep the witness running.

Verify and view the recorded events:

```bash
./logger verify
cat logs/events.log
```

### 2. Multi-Threaded Stress Test

Start the witness and logger, then start the collector in quiet mode:

```bash
sudo ./collector --filter /tmp/cyse570_stress --socket logs/logger.sock --exclude-pid $(pgrep -x logger) --quiet
```

Generate 10,000 operations using 10 threads:

```bash
./stress_test /tmp/cyse570_stress 10 1000
```

Stop the collector and logger, then verify the log:

```bash
./logger verify
```

Check the collector output for dropped events and daemon errors.

### 3. WAL Crash Recovery

The WAL stores pending events so they can be recovered if the logger crashes before a checkpoint is completed.

With the witness and logger running:

```bash
./logger send 123 1000 /tmp/test1
./logger send 124 1000 /tmp/test2
kill -9 $(pgrep -x logger)
```

Recover the pending events and verify the log:

```bash
./logger recover
./logger verify
```

The logger must be terminated before the next checkpoint to demonstrate recovery.

### 4. Merkle Proof Verification

A Merkle root is generated for each committed batch. This allows individual events to be verified without reading the entire log.

With the logger stopped and witness running:

```bash
./logger prove 2 > /tmp/proof.txt
./logger verify-proof /tmp/proof.txt
```

A valid proof should pass verification. A modified proof should fail.

### 5. Key Rotation

The authentication key changes every 1,000 events to reduce the risk of previous keys being compromised.

After generating at least 1,000 events, stop the logger and run:

```bash
cat checkpoints/checkpoint.dat
./logger verify
```

Checkpoint format:

```text
epoch|sequence|hash|HMAC
```

The epoch should increase every 1,000 events.

### 6. Tamper Detection

With the logger stopped, back up the original log and modify the first entry:

```bash
cp logs/events.log /tmp/events_original.log
sed -i '1s|/tmp/|/bad/|' logs/events.log
./logger verify
ls -la logs/evidence/
```

Verification should fail, and a read-only copy of the tampered log should be saved in `logs/evidence/`.

Restore the original log:

```bash
cp /tmp/events_original.log logs/events.log
```

The witness can also detect changes to previously witnessed history even if the local hash chain and checkpoint HMAC are recalculated.

### 7. Relative & `dirfd` Path Handling Test

With the witness, logger, and collector (`--filter /tmp/cyse570_evasion`) running, test `AT_FDCWD`, `..` traversal, and explicit `dirfd` handling:

```bash
./stress_test /tmp/cyse570_evasion --evasion
cat logs/events.log
```

To benchmark `dirfd`-relative `openat()` concurrency across 10 threads (20,000 operations):

```bash
./stress_test /tmp/cyse570_stress 10 2000 --relative
```

### 8. Active eBPF Inode Tamper Tripwire

Start the collector with `--protect-dir` and `--witness` enabled so kernel kprobes monitor `events.log`, `checkpoint.dat`, `secret.key`, and `wal.log` by `(dev, ino)`:

```bash
LOGGER_PID=$(pgrep -x logger)
sudo ./collector --filter /tmp/cyse570_demo --socket logs/logger.sock --protect-dir . --witness 127.0.0.1:9443 --exclude-pid "$LOGGER_PID" --logger-pid "$LOGGER_PID"
```

Attempting a hardlink write (`ln logs/events.log /tmp/evil_link.log && echo test >> /tmp/evil_link.log`) or unauthorized key read (`cat checkpoints/secret.key > /dev/null`) triggers an immediate `[TAMPER ALERT]` in the collector and forwards an `ALERT` record to `witness_records.log`.

## Runtime Files

| File | Purpose |
|---|---|
| `logs/events.log` | Recorded events and hash chain |
| `logs/wal.log` | Pending events for crash recovery |
| `logs/logger.sock` | Communication socket |
| `logs/logger.lock` | Prevents conflicting logger operations |
| `logs/evidence/` | Read-only tampered log backups |
| `checkpoints/checkpoint.dat` | Authenticated checkpoint |
| `checkpoints/secret.key` | Current epoch and key |
| `checkpoints/merkle.dat` | Batch Merkle roots |
| `witness_records.log` | Checkpoints stored by the witness |
| `certs/` | TLS certificates and keys |


## Cleanup Between Runs

Stop all running processes before removing disposable test data:

```bash
rm -rf logs checkpoints witness_records.log
rm -rf /tmp/cyse570_demo /tmp/cyse570_stress /tmp/cyse570_evasion /tmp/evil_link.log
```

The local and witness records should be reset together to prevent checkpoint conflicts. TLS certificates can be reused.

## Security Limitations

For testing, the logger and witness can run on the same machine. However, the witness should run on a separate trusted machine to protect witnessed records if the logger's machine is compromised.
