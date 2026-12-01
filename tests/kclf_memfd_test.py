#!/usr/bin/env python3
"""Fault-test the actual kernel-side memfd allocator (Linux/WSL, ASan/UBSan)."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "module/kclf/kclf_file.c").read_text()
source = source[source.index("static void stage_name("):source.index("/* Offset write")]
prelude = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
typedef uint64_t u64;
struct file { int refs; } backing;
static int kclf_tmp_backing = 1, creates, put_count, maps, create_error, map_error;
static u64 length, at, protection, map_flags;
static char last_name[22];
static u64 random_state = 0x123456789abcdefULL;
static u64 get_random_u64(void) {
    random_state ^= random_state << 13; random_state ^= random_state >> 7;
    random_state ^= random_state << 17; return random_state;
}
static struct file *create(const char *name, loff_t size, unsigned long flags) {
    assert(size > 0 && !flags && !backing.refs); creates++;
    strcpy(last_name, name); length = size;
    if (create_error == 1) return NULL;
    if (create_error) return (void *)(intptr_t)create_error;
    backing.refs = 1; return &backing;
}
static void put(struct file *file) { assert(file == &backing && backing.refs > 0); backing.refs--; put_count++; }
static u64 map(void *file, u64 addr, u64 size, unsigned long prot, unsigned long flags, u64 offset) {
    assert(file == &backing && backing.refs == 1 && !offset && size == length);
    maps++; at = addr; protection = prot; map_flags = flags;
    if (map_error) return (u64)(long)map_error;
    backing.refs++; // the VMA must survive dropping the creator's reference
    return addr ? addr : 0x100000;
}
static struct {
    struct file *(*shmem_file_setup)(const char *, loff_t, unsigned long);
    void (*fput)(struct file *);
    u64 (*vm_mmap)(void *, u64, u64, unsigned long, unsigned long, u64);
} kclf_ks = {create, put, map};
'''
main = r'''
int main(void) {
    unsigned seen = 0;
    for (unsigned i = 0; i < 512; i++) {
        u64 page = (u64)4096 << (2 * (i % 3)); // 4K/16K/64K
        u64 addr = i & 1 ? 0x200000 : 0;
        unsigned long flags = addr ? 0x12 : 2;
        unsigned long prot = i % 4; // NONE, R, W, RW
        char previous[22]; strcpy(previous, last_name);
        assert(kclf_map_memfd(addr, page, prot, flags) == (addr ? addr : 0x100000));
        assert(at == addr && map_flags == flags && protection == prot);
        assert(backing.refs == 1 && put_count == (int)i * 2 + 1);
        size_t n = strlen(last_name);
        assert(!strncmp(last_name, "memfd:", 6) && n >= 11 && n <= 21);
        for (size_t j = 6; j < n; j++) assert(last_name[j] >= 'a' && last_name[j] <= 'z');
        assert(strcmp(previous, last_name)); seen |= 1U << (n - 11);
        put(&backing); // model munmap
    }
    assert(seen == 0x7ff && creates == 512 && maps == 512);
    int before = creates;
    assert((long)kclf_map_memfd(0, 0, 3, 2) == -EINVAL);
    assert((long)kclf_map_memfd(0, UINT64_MAX, 3, 2) == -EINVAL);
    assert((long)kclf_map_memfd(0, 4096, 3, 0x22) == -EINVAL);
    assert((long)kclf_map_memfd(0, 4096, 3, 3) == -EINVAL && creates == before);
    kclf_tmp_backing = 0;
    assert((long)kclf_map_memfd(0, 4096, 3, 2) == -EOPNOTSUPP && creates == before);
    kclf_tmp_backing = 1;
    kclf_ks.shmem_file_setup = NULL;
    assert((long)kclf_map_memfd(0, 4096, 3, 2) == -EOPNOTSUPP);
    kclf_ks.shmem_file_setup = create;
    kclf_ks.vm_mmap = NULL;
    assert((long)kclf_map_memfd(0, 4096, 3, 2) == -EOPNOTSUPP);
    kclf_ks.vm_mmap = map;
    create_error = 1;
    assert((long)kclf_map_memfd(0, 4096, 3, 2) == -ENOMEM && !backing.refs);
    create_error = -ENOSPC;
    assert((long)kclf_map_memfd(0, 4096, 3, 2) == -ENOSPC && !backing.refs);
    create_error = 0; map_error = -EACCES;
    before = put_count;
    assert((long)kclf_map_memfd(0, 4096, 3, 2) == -EACCES && !backing.refs && put_count == before + 1);
    puts("PASS KCLF memfd: 512 names, all lengths, 4K/16K/64K, fixed/guard/RW, file lifetime, failures");
}
'''
with tempfile.TemporaryDirectory(prefix="urov-memfd-") as directory:
    c = Path(directory) / "test.c"
    exe = Path(directory) / "test"
    c.write_text(prelude + source + main)
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
                    "-fsanitize=address,undefined", str(c), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
