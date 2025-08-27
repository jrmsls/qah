// path_boom.c
// Purpose: cause a fast path explosion for symbolic execution from entry,
//          but remain trivial if we snapshot at strcmp via Qiling.
//
// How it works:
// - We read a line into `buf`.
// - We run 20 dependent branches that hinge on buf[i], creating ~2^20 paths.
//   Starting angr from entry will explore/queue a huge number of states.
// - At the end, we do a simple strcmp(buf, "QAHOK") and print "Correct!" on success.
// - With QAH: stop at strcmp, make the first argument symbolic, and ask angr to
//   find stdout "Correct!" → instant solve knowing only the final check matters.

#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int noisy_branch_machine(const unsigned char *buf, size_t n) {
    // This function amplifies path explosion:
    // Each iteration introduces one branch that depends on input.
    // 20 iterations → ~2^20 paths in the worst case.
    // We keep it simple and pure; no UB, no syscalls.
    uint64_t acc = 0x1234567890abcdefULL;

    // If input is shorter, we wrap around. Still data-dependent.
    for (int i = 0; i < 20; i++) {
        unsigned char b = buf[i % n] ^ (unsigned char)(i * 13u + 7u);
        // One clean branch per iteration, on a single input-dependent bit:
        if ((b & 1u) != 0) {
            acc = (acc << 1) ^ (uint64_t)b;
        } else {
            acc = (acc >> 1) + (uint64_t)(b * 3u + 1u);
        }
        // Make dataflow clearly input-driven so both sides remain feasible:
        acc ^= (uint64_t)(b * (i + 1));
    }

    // Return a value that depends on all branches,
    // so the solver can't prune trivially from entry.
    return (int)(acc ^ (acc >> 17) ^ (acc >> 33));
}

int main(void) {
    char buf[64] = {0};
    printf("Enter password: ");
    fflush(stdout);
    if (scanf("%63s", buf) != 1) {
        puts("Wrong!");
        return 1;
    }

    // Do a branch bomb to keep a symbolic engine busy from entry.
    volatile int junk = noisy_branch_machine((const unsigned char *)buf, strlen(buf));
    if ((junk & 0x1234) == 0x42) {
        // A tiny post-condition to keep junk “live”.
        putchar('.');
    }

    // Final easy check. THIS is where we want to snapshot for QAH.
    if (strcmp(buf, "QAHOK") == 0) {
        puts("Correct!");
    } else {
        puts("Wrong!");
    }
    return 0;
}
