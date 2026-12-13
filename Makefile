# compiler and eBPF tool configuration
CLANG ?= clang
BPFTOOL ?= bpftool
CC ?= gcc
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH)
USER_CFLAGS := -O2 -Wall -Wextra -I/usr/local/include -I/usr/include
# PHASE 4: link OpenSSL (-lssl -lcrypto) for collector mTLS witness alerts
USER_LDFLAGS := -L/usr/local/lib64 -L/usr/local/lib -L/usr/lib64 -Wl,-rpath,/usr/local/lib64:/usr/local/lib:/usr/lib64 -lbpf -lelf -lz -lssl -lcrypto

# PHASE 4 ADDITION: includes witness server in build.
all: collector logger stress_test witness

# Generates kernel type definitions from BTF
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# Compiles eBPF kernel bytecode
monitor.bpf.o: monitor.bpf.c vmlinux.h event.h
	$(CLANG) $(BPF_CFLAGS) -c monitor.bpf.c -o monitor.bpf.o

# generates libbpf skeleton header
monitor.skel.h: monitor.bpf.o
	$(BPFTOOL) gen skeleton monitor.bpf.o > monitor.skel.h

# Builds user-space eBPF collector.
collector: collector.c monitor.skel.h event.h
	$(CC) $(USER_CFLAGS) collector.c -o collector $(USER_LDFLAGS)

# Builds single writer cryptographic logging daemon
logger: logger.c
	# PHASE 4 ADDITION: links TLS support for witness communication.
	$(CC) -O2 -Wall logger.c -o logger -lssl -lcrypto

# PHASE 4 ADDITION: Builds the separate TLS witness server.
witness: witness.c
	$(CC) -O2 -Wall witness.c -o witness -lssl -lcrypto

# builds multi-threaded concurrency stress test
stress_test: stress_test.c
	$(CC) -O2 -Wall -pthread stress_test.c -o stress_test

# PHASE 4: Generate self-signed CA, witness server, and client mTLS certificates
certs:
	@mkdir -p certs
	openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
		-keyout certs/ca.key -out certs/ca.crt \
		-subj "/CN=CYSE570-Audit-CA" 2>/dev/null
	openssl req -newkey rsa:2048 -nodes \
		-keyout certs/witness.key -out certs/witness.csr \
		-subj "/CN=localhost" 2>/dev/null
	openssl x509 -req -in certs/witness.csr -CA certs/ca.crt -CAkey certs/ca.key \
		-CAcreateserial -out certs/witness.crt -days 30 2>/dev/null
	openssl req -newkey rsa:2048 -nodes \
		-keyout certs/client.key -out certs/client.csr \
		-subj "/CN=cyse570-client" 2>/dev/null
	openssl x509 -req -in certs/client.csr -CA certs/ca.crt -CAkey certs/ca.key \
		-CAcreateserial -out certs/client.crt -days 30 2>/dev/null
	chmod 600 certs/*.key
	rm -f certs/*.csr certs/*.srl
	@echo "Generated mTLS certificates in certs/"

# Removes all generated headers, object files, and binaries.
clean:
	rm -f vmlinux.h monitor.bpf.o monitor.skel.h collector logger stress_test witness
