#!/usr/bin/env python3
"""Build the sibling TLS fixture against embedded code, adding memfd assertions."""
import argparse
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--clang", required=True)
parser.add_argument("--out", type=Path, default=root / "out/tests")
parser.add_argument("--kclf", type=Path, default=root.parent / "kclf")
parser.add_argument("--run", action="store_true")
args = parser.parse_args()
args.out.mkdir(parents=True, exist_ok=True)
source = (args.kclf / "test/tls/runtime.c").read_text()


def replace(old, new):
    global source
    if source.count(old) != 1:
        raise RuntimeError("TLS fixture changed: " + old)
    source = source.replace(old, new, 1)


replace('#include "kclf_tls.h"', '#include "kclf_tls.h"\n#include <dirent.h>')
replace("static void verify_initial(unsigned char *p)", r'''
static int initial_fds;
static int fd_count(void) {
    DIR *dir = opendir("/proc/self/fd"); assert(dir);
    int n = 0; while (readdir(dir)) n++;
    closedir(dir); return n;
}
static void checked_abort(void) {
    /* Closing a failed ftruncate/mmap fd is observable before abort exits. */
    if (fd_count() != initial_fds) _exit(98);
    abort();
}
static void check_memfd(void *p) {
    FILE *maps = fopen("/proc/self/maps", "re"); assert(maps);
    char line[512], perms[5], name[256];
    unsigned long first, last;
    int found = 0;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%lx-%lx %4s %*s %*s %*s %255[^\n]", &first, &last, perms, name) != 4 ||
            (uintptr_t)p < first || (uintptr_t)p >= last) continue;
        assert(!strcmp(perms, "rw-p") && !strncmp(name, "/memfd:", 7));
        size_t n = 0;
        while (name[7 + n] >= 'a' && name[7 + n] <= 'z') n++;
        assert(n >= 5 && n <= 15 && !strcmp(name + 7 + n, " (deleted)"));
        found = 1; break;
    }
    fclose(maps); assert(found);
}
static void verify_initial(unsigned char *p)''')
replace('    assert(((uintptr_t)p & 65535) == 3);',
        '    check_memfd(p);\n    assert(((uintptr_t)p & 65535) == 3);')
replace('state[KT_ABORT / 8] = (uintptr_t)abort;',
        'state[KT_ABORT / 8] = (uintptr_t)checked_abort;\n    initial_fds = fd_count();')
replace('for (int failure = 0; failure < 3; failure++)',
        'assert(fd_count() == initial_fds);\n    for (int failure = 0; failure < 6; failure++)')
replace('            if (failure == 2) deny_syscall(__NR_rt_sigprocmask);',
        '            if (failure == 2) deny_syscall(__NR_rt_sigprocmask);\n'
        '            if (failure == 3) deny_syscall(__NR_getrandom);\n'
        '            if (failure == 4) deny_syscall(__NR_memfd_create);\n'
        '            if (failure == 5) deny_syscall(__NR_ftruncate);')
replace('    return 0;\n}', '    puts("PASS TLS memfd names, private VMAs, allocation syscall failures and fd cleanup");\n    return 0;\n}')
c = args.out.resolve() / "tls-memfd-runtime.c"
exe = args.out.resolve() / "tls-memfd-runtime"
c.write_text(source)
subprocess.run([args.clang, "--target=aarch64-linux-android26", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wl,-z,max-page-size=16384", "-Wl,-z,common-page-size=4096",
                "-I" + str(root / "module/kclf"), str(c),
                str(args.kclf / "test/tls/registers.S"), str(root / "module/kclf/kclf_tls.S"),
                "-o", str(exe)], check=True)
if args.run:
    remote = "/data/local/tmp/urov-tls-memfd-runtime"
    subprocess.run(["adb", "push", str(exe), remote], check=True)
    subprocess.run(["adb", "shell", "chmod", "755", remote], check=True)
    subprocess.run(["adb", "shell", remote], check=True)
print("Built", exe)
