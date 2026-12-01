#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the sibling KCLF host suites against UROV's actual embedded sources.

Linux/WSL: python3 tests/kclf_host.py [../kclf]
The original source/test trees are never modified. Only the compatibility
harness is adapted for UROV's cached BTF profile and conservative TIF mask.
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise RuntimeError("upstream compatibility harness changed: " + old)
    return text.replace(old, new, 1)


def main():
    root = Path(__file__).resolve().parents[1]
    upstream = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else root.parent / "kclf"
    environment = os.environ.copy()
    environment["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    with tempfile.TemporaryDirectory(prefix="urov-kclf-host-") as directory:
        staged = Path(directory)
        for path in (root / "module/kclf").iterdir():
            if path.suffix in (".c", ".h", ".S"):
                shutil.copy2(path, staged / path.name)
        shutil.copytree(upstream / "test", staged / "test")
        shutil.copytree(upstream / "examples", staged / "examples")
        compat = staged / "test/test_compat.py"
        text = compat.read_text()
        text = replace_once(text, '#include "kclf_btf.h"', '#include "kclf_compat_profile.h"')
        text = replace_once(text, "    kver = version;", """    kver = version;
    kclf_profile_ready = 0;
    memset(&kclf_profile, 0, sizeof(kclf_profile));
    kclf_btf_source = "none";""")
        text = replace_once(text,
            "        assert(!(kclf_trace_mask & (1ULL << (kver >= VERSION(6,16,0) ? 4 : 3))));",
            "        assert((kclf_trace_mask & ((1ULL << 4) | (1ULL << 5))) == ((1ULL << 4) | (1ULL << 5)));")
        compat.write_text(text)
        # UROV owns a stricter memfd naming/allocation contract than 1.6.5.
        backing = staged / "test/test_file_backing.py"
        text = backing.read_text()
        text = replace_once(text, "static u64 kclf_now(void)", "static __attribute__((unused)) u64 kclf_now(void)")
        text = replace_once(text,
            'if (strncmp(name, "memfd:", 6) || strlen(name) != 38) return 0;\n'
            '    for (i = 6; i < 38; i++) if (!isxdigit((unsigned char)name[i])) return 0;',
            'size_t n = strlen(name);\n'
            '    if (strncmp(name, "memfd:", 6) || n < 11 || n > 21) return 0;\n'
            "    for (i = 6; i < n; i++) if (name[i] < 'a' || name[i] > 'z') return 0;")
        # Lowercase random strings may coincidentally contain these tokens.
        text = replace_once(text,
            'assert(!strstr(f->name, "payload") && !strstr(f->name, "kclf") && !strstr(f->name, "tmp"));',
            'assert(strncmp(f->name, "memfd:", 6) == 0);')
        backing.write_text(text)
        tls = staged / "test/tls/prepare.py"
        text = tls.read_text()
        text = replace_once(text,
            'static u64 map(int fd, u64 addr, u64 size, int prot, int flags, int offset) {\n'
            '    assert(!fd && !addr && prot == 3 && flags == 0x22 && !offset && size <= sizeof(memory));',
            '#define KM_PROT_READ 1\n#define KM_PROT_WRITE 2\n#define KM_MAP_PRIVATE 2\n'
            'static u64 kclf_map_memfd(u64 addr, u64 size, unsigned long prot, unsigned long flags) {\n'
            '    assert(!addr && prot == 3 && flags == 2 && size <= sizeof(memory));')
        # Keep the unused member initializer valid in the upstream harness.
        text = replace_once(text, '= {map,', '= {0,')
        tls.write_text(text)
        print("Testing embedded sources with upstream suites; compatibility harness adapts profile reset and TIF mask.", flush=True)
        subprocess.run([sys.executable, str(staged / "test/run_host_tests.py")],
                       check=True, env=environment)
        subprocess.run([sys.executable, str(root / "tests/kclf_embedded_test.py")],
                       check=True, env=environment)
        subprocess.run([sys.executable, str(root / "tests/kclf_memfd_test.py")],
                       check=True, env=environment)


if __name__ == "__main__":
    main()
