/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Build this exact harness against old and new decode.c/decode.h separately.
 * It measures decoding only, not exception, memory-copy or FPSIMD overhead. */
#include <stdio.h>
#include <time.h>
#include "decode.h"

static uint64_t ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000U + t.tv_nsec;
}
int main(void)
{
    static const uint32_t ops[] = {
        0xf9400002U, 0x39400002U, 0x39800002U, 0xf8408402U,
        0xf8617802U, 0xa9400c02U, 0x69400c02U, 0x3dc00002U,
        0x3cc10402U, 0xad400c02U, 0x4c407000U, 0x4c408000U,
        0x4c404000U, 0x4c400000U, 0x4c402000U, 0x4c406000U
    };
    struct uro_regs r = {{0}, 0x40000, 0x80000, 0};
    struct uro_load d;
    uint64_t sum = 0;
    r.x[0] = 0x20000; r.x[1] = 32;
    for (unsigned round = 0; round < 7; ++round) {
        uint64_t start = ns();
        for (unsigned i = 0; i < 4000000; ++i) {
            if (uro_decode(ops[i & 15], &r, &d)) return 1;
            sum += d.address + d.total + d.rt;
        }
        uint64_t picoseconds = (ns() - start) / 4000;
        printf("round=%u decode_ns=%llu.%03llu descriptor=%zu checksum=%llu\n", round,
               (unsigned long long)(picoseconds / 1000), (unsigned long long)(picoseconds % 1000),
               sizeof(d), (unsigned long long)sum);
    }
    return 0;
}
