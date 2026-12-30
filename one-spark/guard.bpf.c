// Refuses every outside look into a process that locked its memory and made itself non-dumpable:
// debugger, /proc/<pid>/mem, map_files, fd, environ, process_vm_readv, pidfd_getfd. Root included.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define VM_LOCKED 0x2000

char LICENSE[] SEC("license") = "GPL";

SEC("lsm/ptrace_access_check")
int BPF_PROG(guard, struct task_struct *child, unsigned int mode, int ret)
{
    if (ret)
        return ret;
    struct mm_struct *mm = child->mm;
    if (!mm)
        return 0;
    unsigned long locked = mm->def_flags & VM_LOCKED;
    unsigned long dumpable = mm->flags.__mm_flags[0] & 3;
    struct task_struct *me = bpf_get_current_task_btf();
    if (locked && dumpable != 1 && me->tgid != child->tgid)
        return -1;
    return 0;
}

// Performance sampling can copy another process's registers and stack, and root is let past the check above.
SEC("lsm/perf_event_open")
int no_perf(void *ctx)
{
    return -1;
}

// Tracing programs can read any process's memory. After this rule loads, only packet and cgroup filters may load.
SEC("lsm/bpf")
int BPF_PROG(no_tracing, int cmd, union bpf_attr *attr, unsigned int size)
{
    if (cmd != 5) // BPF_PROG_LOAD
        return 0;
    __u32 type = attr->prog_type;
    // socket filter, tc, cgroup skb/sock/device/sockaddr/sysctl/sockopt, xdp
    if (type == 1 || type == 3 || type == 4 || type == 6 || type == 8 || type == 9 || type == 15 || type == 18 || type == 23 || type == 25)
        return 0;
    return -1;
}
