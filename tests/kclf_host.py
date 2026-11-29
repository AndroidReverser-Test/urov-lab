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
        print("Testing embedded sources with upstream suites; compatibility harness adapts profile reset and TIF mask.", flush=True)
        subprocess.run([sys.executable, str(staged / "test/run_host_tests.py")],
                       check=True, env=environment)
        subprocess.run([sys.executable, str(root / "tests/kclf_embedded_test.py")],
                       check=True, env=environment)


if __name__ == "__main__":
    main()
