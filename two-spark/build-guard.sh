set -e
cd "$(dirname "$0")"
sudo apt-get install -y -q libbpf-dev >/dev/null
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -c guard.bpf.c -o guard.bpf.o
bpftool gen skeleton guard.bpf.o > guard.skel.h
cc -O2 -Wall guard.c -o guard -lbpf
