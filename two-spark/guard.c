// guard PROGRAM ARGS...: loads the rule, keeps its link open across exec (never pinned, so it cannot be
// removed while this process or a child that inherited the descriptor lives), then runs PROGRAM.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include "guard.skel.h"

int main(int argc, char **argv)
{
    struct guard_bpf *skel = guard_bpf__open_and_load();
    if (argc < 2 || !skel || guard_bpf__attach(skel)) { fprintf(stderr, "guard: cannot load the rule\n"); return 1; }
    int fds[] = {bpf_link__fd(skel->links.guard), bpf_link__fd(skel->links.no_perf), bpf_link__fd(skel->links.no_tracing)};
    char numbers[64] = "";
    for (int i = 0; i < 3; i++) {
        if (fds[i] < 0 || fcntl(fds[i], F_SETFD, 0)) return 1;
        snprintf(numbers + strlen(numbers), sizeof numbers - strlen(numbers), "%s%d", i ? "," : "", fds[i]);
    }
    setenv("GUARD_FD", numbers, 1);
    execv(argv[1], argv + 1);
    perror("guard: exec");
    return 1;
}
