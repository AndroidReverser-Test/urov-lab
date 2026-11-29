#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the production embedded read bridge in target and worker contexts."""
from pathlib import Path
import subprocess
import tempfile


def function(source, signature):
    start = source.index(signature + "\n{")
    opening = source.index("{", start)
    depth = 0
    for index in range(opening, len(source)):
        depth += (source[index] == "{") - (source[index] == "}")
        if not depth:
            return source[start:index + 1]
    raise AssertionError(signature)


root = Path(__file__).resolve().parents[1]
engine = (root / "module/kclf/kclf_exec.c").read_text()
backend = (root / "module/backend.c").read_text()
prelude = r'''
#include <assert.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
typedef uint64_t u64;
#define UROV_KCLF_EMBEDDED
#define KCLF_USER_MAX (1ULL << 48)
static int kclf_user_tbi = 1, g_ready = 1, reads, result = 4;
static int target_mm, worker_mm, target_task, worker_task;
static void *current = &target_task, *last_mm;
static unsigned long last_addr;
static void *mm_of_task(void *task) {
    if (task == &target_task) return &target_mm;
    if (task == &worker_task) return &worker_mm;
    return 0;
}
static int uz_user_range(uint64_t addr, uint64_t len) {
    return addr && addr < KCLF_USER_MAX && len <= KCLF_USER_MAX - addr;
}
static int uz_access_vm(void *mm, unsigned long addr, void *buf, int len, unsigned flags) {
    assert(flags == 0);
    reads++; last_mm = mm; last_addr = addr;
    if (result == len) memset(buf, 0x42, (unsigned)len);
    return result;
}
'''
main = r'''
int main(void) {
    unsigned char bytes[8] = {0};
    assert(kclf_urds(0x1000, bytes, 4) == 0 && last_mm == &target_mm && bytes[0] == 0x42);
    current = &worker_task;
    assert(kclf_urds(0xab00000000002000ULL, bytes, 4) == 0 && last_mm == &worker_mm && last_addr == 0x2000);
    result = 2;
    assert(kclf_urds(0x2000, bytes, 4) == -EFAULT);
    result = -EBUSY;
    assert(kclf_urds(0x2000, bytes, 4) == -EBUSY);
    int before = reads;
    assert(kclf_urds(0, bytes, 4) == -EFAULT);
    assert(kclf_urds(0x1000, bytes, -1) == -EFAULT);
    assert(kclf_urds(KCLF_USER_MAX - 2, bytes, 4) == -EFAULT);
    g_ready = 0;
    assert(kclf_urds(0x1000, bytes, 4) == -EOPNOTSUPP);
    g_ready = 1; current = 0;
    assert(kclf_urds(0x1000, bytes, 4) == -ESRCH && reads == before);
    puts("embedded real-read bridge: target/borrowed mm, TBI, short read and error propagation PASS");
}
'''
with tempfile.TemporaryDirectory(prefix="urov-kclf-bridge-") as directory:
    source = Path(directory) / "bridge.c"
    exe = Path(directory) / "bridge"
    source.write_text(prelude +
        function(backend, "int urov_z_read_current_real(unsigned long addr, void *buf, int len)") +
        function(engine, "static int kclf_user_range(u64 addr, u64 len)") +
        function(engine, "int kclf_urds(u64 addr, void *buf, int len)") + main)
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", str(source), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
