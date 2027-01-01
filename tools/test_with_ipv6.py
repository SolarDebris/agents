#!/usr/bin/env python3
"""Checks with_ipv6.py. Needs the small kernel from tools/ipv6/build.sh."""
import hashlib
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from with_ipv6 import KERNEL

TOOL = [sys.executable, "-B", str(Path(__file__).with_name("with_ipv6.py")), "--always"]


def run(*args):
    return subprocess.run([*TOOL, *args], capture_output=True, timeout=60)


def left(tmp):
    return [p for p in Path("/proc").iterdir() if p.name.isdigit() and f"init={tmp}".encode() in read(p / "cmdline")]


def read(path):
    try:
        return path.read_bytes()
    except OSError:
        return b""


def main():
    if not KERNEL.is_file():
        sys.exit("first run tools/ipv6/build.sh")
    failed = 0

    def check(name, ok, detail=""):
        nonlocal failed
        failed += not ok
        print("PASS" if ok else "FAIL", name, "" if ok else detail)

    with tempfile.TemporaryDirectory() as tmp:
        os.environ["TMPDIR"] = tmp
        secret = os.environ["SECRET"] = "not for the run"
        done = run("sh", "-c", "echo out; echo err >&2; exit 7")
        check("passes on output, errors and exit status", (done.returncode, done.stdout, done.stderr) == (7, b"out\n", b"err\n"), done)
        done = run("python3", "-c", "import socket; s = socket.create_server(('::1', 0), family=socket.AF_INET6); c = socket.create_connection(s.getsockname()[:2]); print('ok')")
        check("has IPv6", done.stdout == b"ok\n", done)
        done = run("sh", "-c", "ls /sys/class/net; cat /proc/net/route | wc -l; env")
        check("has no way out and does not see the environment", done.stdout.startswith(b"dummy0\nlo\n1\n") and secret.encode() not in done.stdout, done)
        text = b"0123456789abcde\n" * 200000
        done = run("python3", "-c", "import sys; sys.stdout.buffer.write(b'0123456789abcde\\n' * 200000)")
        check("passes on 3 MB without a change", hashlib.sha256(done.stdout).digest() == hashlib.sha256(text).digest(), len(done.stdout))
        run("sh", "-c", f"echo kept > {tmp}/real; echo gone > $TMPDIR/memory")
        check("writes files for real, except in TMPDIR", read(Path(tmp, "real")) == b"kept\n" and sorted(os.listdir(tmp)) == ["real"], os.listdir(tmp))
        done = run("sh", "-c", "kill -SEGV $$")
        check("reports a signal as the shell does", done.returncode == 139, done)
        check("reports a missing program", run("/no/such/program").returncode == 127)
        start = time.time()
        done = run("--time", "3", "sleep", "100")
        check("stops after --time", done.returncode == 124 and time.time() - start < 6, done)
        tool = subprocess.Popen([*TOOL, "sleep", "50"])
        time.sleep(2)
        seen = len(left(tmp))
        os.kill(tool.pid, signal.SIGKILL)
        tool.wait()
        time.sleep(1)
        check("leaves nothing running when it is killed", seen and not left(tmp), (seen, left(tmp)))
    print(f"{failed} failed" if failed else "all passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
