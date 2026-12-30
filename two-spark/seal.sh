#!/bin/bash
# One-way locks. None of these can be undone without a reboot.
set -e
/sbin/kexec -p -u 2>/dev/null || true
sysctl -qw kernel.kexec_load_disabled=1
sysctl -qw kernel.yama.ptrace_scope=3
echo confidentiality > /sys/kernel/security/lockdown
