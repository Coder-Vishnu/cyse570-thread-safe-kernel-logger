import os
import time
import socket
import shutil
import hashlib
import hmac
import struct
import tempfile
import subprocess
from pathlib import Path

project = Path.cwd()
test_dir = Path(tempfile.mkdtemp(prefix="phase4_test_"))
passed = failed = 0
logger = witness = None


def check(name, result):
    global passed, failed
    if result:
        print("[PASS] " + name, flush=True)
        passed += 1
    else:
        print("[FAIL] " + name, flush=True)
        failed += 1


def run(*args):
    return subprocess.run(["./logger", *args], cwd=test_dir,
                          capture_output=True, text=True, timeout=120)


def start_logger():
    global logger
    logger = subprocess.Popen(["./logger", "daemon"], cwd=test_dir,
                              stdout=output, stderr=output)
    for i in range(100):
        if logger.poll() is not None:
            raise RuntimeError("Logger stopped unexpectedly")
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(str(test_dir / "logs/logger.sock"))
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("Logger failed to start")


def stop_logger(crash=False):
    global logger
    if logger and logger.poll() is None:
        if crash:
            logger.kill()
        else:
            logger.terminate()
        logger.wait(timeout=30)
    logger = None


def send_batches(counts):
    responses = []
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(str(test_dir / "logs/logger.sock"))
        reader = s.makefile("rb")
        for count in counts:
            message = f"BATCH {count}\n"
            for i in range(count):
                message += f"123 1000 /tmp/test_{i}\n"
            s.sendall(message.encode())
            response = reader.readline().decode().strip()
            responses.append(response == f"OK {count}")
        reader.close()
    return all(responses)


def log_count():
    return len((test_dir / "logs/events.log").read_text().splitlines())


def checkpoint():
    data = (test_dir / "checkpoints/checkpoint.dat").read_text().strip().split("|")
    return int(data[0]), int(data[1])


print("\n===== PHASE 4 AUTOMATED TESTS =====\n")
print("Test directory:", test_dir, flush=True)
try:
    shutil.copy2(project / "logger", test_dir / "logger")
    shutil.copy2(project / "witness", test_dir / "witness")
    shutil.copytree(project / "certs", test_dir / "certs")
    (test_dir / "logs").mkdir(mode=0o700)
    (test_dir / "checkpoints").mkdir(mode=0o700)
    output = open(test_dir / "test_output.log", "w")
    witness = subprocess.Popen(["./witness"], cwd=test_dir, stdout=output, stderr=output)
    time.sleep(1)
    if witness.poll() is not None:
        raise RuntimeError("Witness failed to start")
    start_logger()
    result = run("send", "123", "1000", "/tmp/basic_test")
    check("Basic event logging", result.returncode == 0 and "OK" in result.stdout)
    check("Persistent socket with multiple batches", send_batches([10, 20, 30]))
    time.sleep(2)
    stop_logger()
    check("All 61 events saved", log_count() == 61)
    merkle = test_dir / "checkpoints/merkle.dat"
    records = test_dir / "witness_records.log"
    local = merkle.read_text().splitlines()
    remote = [line.removeprefix("CHECKPOINT ") for line in records.read_text().splitlines()
              if line.startswith("CHECKPOINT ")]
    check("Merkle roots received by TLS witness", bool(local) and local == remote)
    result = run("verify")
    print(result.stdout.strip())
    check("Hash chain and witness verification", result.returncode == 0 and
          "Witness confirmed through sequence 61" in result.stdout)
    result = run("prove", "2")
    proof = test_dir / "proof.txt"
    proof.write_text(result.stdout)
    verified = run("verify-proof", "proof.txt")
    check("Merkle proof generation and verification", result.returncode == 0 and verified.returncode == 0)
    original_proof = proof.read_text()
    proof.write_text(original_proof.replace("/tmp/", "/bad/", 1))
    result = run("verify-proof", "proof.txt")
    check("Modified Merkle proof rejected", result.returncode != 0)
    proof.write_text(original_proof)
    start_logger()
    before = checkpoint()[1]
    sent = send_batches([5])
    wal = test_dir / "logs/wal.log"
    wal_pending = wal.stat().st_size > 0
    stop_logger(crash=True)
    check("Uncheckpointed events saved in WAL", sent and wal_pending)
    result = run("recover")
    print(result.stdout.strip())
    check("WAL recovery after kill -9", wal_pending and result.returncode == 0 and
          log_count() == before + 5 and wal.stat().st_size == 0)
    key_path = test_dir / "checkpoints/secret.key"
    old_key = key_path.read_bytes()
    start_logger()
    current = checkpoint()[1]
    remaining = 1000 - current
    batches = [100] * (remaining // 100)
    if remaining % 100:
        batches.append(remaining % 100)
    sent = send_batches(batches)
    stop_logger()
    epoch, sequence = checkpoint()
    new_key = key_path.read_bytes()
    check("Key rotation at 1000 events", sent and epoch == 1 and sequence == 1000 and old_key[8:] != new_key[8:])
    result = run("verify")
    check("Integrity after key rotation", result.returncode == 0 and
          "Witness confirmed through sequence 1000" in result.stdout)
    log = test_dir / "logs/events.log"
    original_log = log.read_bytes()
    log.write_bytes(original_log.replace(b"/tmp/", b"/bad/", 1))
    result = run("verify")
    check("Modified log entry detected", result.returncode != 0)
    evidence = test_dir / "logs/evidence"
    check("Tampered log evidence preserved", evidence.exists() and any(evidence.iterdir()))
    log.write_bytes(original_log)
    cp = test_dir / "checkpoints/checkpoint.dat"
    original_cp = cp.read_bytes()
    previous = "0" * 64
    rewritten = []
    for i, line in enumerate(original_log.decode().splitlines()):
        fields = line.split("|")
        if i == 0:
            fields[6] = "/tmp/modified_history"
        fields[-2] = previous
        body = "|".join(fields[:-1])
        digest = hashlib.sha256(body.encode()).hexdigest()
        rewritten.append(body + "|" + digest)
        previous = digest
    log.write_text("\n".join(rewritten) + "\n")
    key_data = key_path.read_bytes()
    epoch = struct.unpack("=Q", key_data[:8])[0]
    key = key_data[8:]
    body = f"{epoch}|{len(rewritten)}|{previous}"
    signature = hmac.new(key, body.encode(), hashlib.sha256).hexdigest()
    cp.write_text(body + "|" + signature + "\n")
    result = run("verify")
    print(result.stdout.strip())
    check("Witness detects rewritten local history", result.returncode != 0 and
          "witness mismatch" in result.stdout.lower())
    log.write_bytes(original_log)
    cp.write_bytes(original_cp)
    result = run("verify")
    check("Restored log passes final verification", result.returncode == 0 and
          "Witness confirmed through sequence 1000" in result.stdout)
except Exception as error:
    print("\n[ERROR]", error)
    failed += 1
finally:
    stop_logger()
    if witness and witness.poll() is None:
        witness.terminate()
        witness.wait(timeout=30)
    print("\n===== FINAL TEST RESULTS =====")
    print("Passed:", passed)
    print("Failed:", failed)
    print("Test files:", test_dir)
    if failed == 0:
        print("ALL EXECUTED TESTS PASSED")
    else:
        print("SOME TESTS FAILED - REVIEW REQUIRED")
