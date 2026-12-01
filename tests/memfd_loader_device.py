#!/usr/bin/env python3
"""Test an already loaded UROV KPM; manage only this run's native fixtures.

Read the device management key from UROV_SUPERKEY. Never unload any KPM.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
import uuid

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--clang", required=True)
parser.add_argument("--out", type=Path, default=root / "out/memfd-loader")
args = parser.parse_args()
key = os.environ["UROV_SUPERKEY"]
args.out.mkdir(parents=True, exist_ok=True)
remote = "/data/local/tmp/urov-memfd-" + uuid.uuid4().hex[:10]
pid = None
evidence = []


def adb(*parts):
    p = subprocess.run(["adb", *map(str, parts)], capture_output=True, text=True, errors="replace", timeout=30)
    output = (p.stdout + p.stderr).strip().replace(key, "<redacted>")
    if p.returncode:
        raise RuntimeError(output)
    return output


def ctl(command):
    output = adb("shell", "/data/local/tmp/kpatch", key, "kpm", "ctl0", "urov-z", "kclf," + command)
    evidence.append(command + " => " + output)
    return output


def complete(expect):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status = ctl("status")
        if re.search(r"state=(done|failed|cancelled)", status) and not re.search(r"pending=| map=", status):
            assert "state=" + expect in status, status
            return status
        time.sleep(.1)
    raise RuntimeError("request did not drain")


def stop():
    global pid
    if pid is not None:
        if adb("shell", "readlink", f"/proc/{pid}/exe") == remote + "/host":
            adb("shell", "kill", str(pid))
        pid = None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ctl("reap")
            if "no manual images" in ctl("images"):
                return
            time.sleep(.1)
        raise RuntimeError("fixture image not reclaimed")


host_source = args.out.resolve() / "host.c"
host_source.write_text('#include <stdio.h>\n#include <time.h>\n#include <unistd.h>\n'
                       'int main(void) { printf("pid=%d\\n", getpid()); fflush(stdout);\n'
                       'struct timespec t={0,100000000}; for(int i=0;i<600;i++) nanosleep(&t,0); return 0; }\n')
flags = [args.clang, "--target=aarch64-linux-android26", "-O2", "-Wall", "-Wextra", "-Werror",
         "-Wl,-z,max-page-size=16384", "-Wl,-z,common-page-size=4096"]
subprocess.run([*flags, str(host_source), "-o", str(args.out / "host")], check=True)
subprocess.run([*flags, "-shared", "-fPIC", "-fno-emulated-tls", str(root / "tests/memfd_loader_probe.c"),
                "-o", str(args.out / "libmemfd-probe.so")], check=True)
try:
    status = adb("shell", "/data/local/tmp/kpatch", key, "kpm", "ctl0", "urov-z", "status")
    assert "state=inactive" in status, status
    assert "no requests" in ctl("status"), "finish existing UROV loader requests first"
    assert "no manual images" in ctl("images"), "finish existing UROV test images first"
    adb("shell", "mkdir", "-p", remote)
    for name in ("host", "libmemfd-probe.so"):
        adb("push", args.out / name, remote + "/" + name)
    adb("shell", "chmod", "755", remote + "/host")
    for mode in ("shared", "private"):
        command = (f"nohup env UROV_EXPECT_CODE_MEMFD={int(mode == 'shared')} {remote}/host "
                   f">{remote}/host.log 2>&1 </dev/null & echo $!")
        pid = int(adb("shell", command).splitlines()[-1])
        # Same readable file, with a path outside the literal tmp staging prefix,
        # exercises ordinary-file PT_LOADs and their separate memfd BSS tail.
        library = remote + "/libmemfd-probe.so"
        if mode == "private":
            library = library.replace("/data/local/tmp/", "/data/local/./tmp/")
        ctl(f"inject,{pid},{library},manual,wake")
        complete("done")
        output = adb("shell", "cat", remote + "/host.log")
        assert "MEMFD_LOADER failed=0 threads=8" in output, output
        assert output.count(" ok=1") == 4, output
        maps = adb("shell", "cat", f"/proc/{pid}/maps")
        (args.out / (mode + "-maps.txt")).write_text(maps)
        stack = int(re.search(r"MAP stack addr=([0-9a-f]+)", output)[1], 16)
        assert not any(int(m[1], 16) <= stack < int(m[2], 16)
                       for m in re.finditer(r"(?m)^([0-9a-f]+)-([0-9a-f]+) ", maps)), "transient stack leaked"
        for name in re.findall(r"/memfd:([^ ]+) \(deleted\)", maps):
            assert re.fullmatch("[a-z]{5,15}", name), name
        images = ctl("images")
        assert "nodelete=tls" in images and "refs=1" in images, images
        image = re.search(r"image=(\d+)", images)[1]
        ctl("reap")
        ctl(f"release,{pid},{image},wake")
        assert "NODELETE" in complete("failed")
        stop()
        evidence.append(mode + "\n" + output)
        print("PASS", mode, output, sep="\n", flush=True)
finally:
    stop()
    (args.out / "loader.log").write_text("\n".join(evidence))
print("PASS shared/private loader: live stack, code, BSS, TLS names, eight threads, stack cleanup, NODELETE, exit/reap")
