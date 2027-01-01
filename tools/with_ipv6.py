#!/usr/bin/env python3
"""Run a command with IPv6 on a machine that has none.

    with_ipv6.py [--mem MB] [--time SECONDS] COMMAND [ARGS...]

If this machine has IPv6, the command simply runs. If not, it runs inside a small Linux kernel that is
itself an ordinary program (User Mode Linux). There it sees the same files, but has its own network
with real IPv6 and no way to the outside. tools/run_rootfs.py calls this by itself when a run
needs IPv6, so use it directly only for other programs.

Build the kernel once with tools/ipv6/build.sh, which takes about two minutes.

Good to know:
- The command gets no input, and only PATH, HOME and LANG from the environment
- What it writes to $TMPDIR is in memory and gone afterwards. Everything else is written for real
- --mem is the memory of the small kernel (default 2048). Copies of a root filesystem count too
- Starting programs and opening files is ten or more times slower than outside. Plain computing is not
- It stops the command after --time seconds (default 55), with everything that it started
"""
import argparse
import json
import os
import resource
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

KERNEL = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "firmware-agents/linux-ipv6"


def has_ipv6():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def copy(reader, stream):
    while data := os.read(reader, 65536):
        while data:
            data = data[stream.write(data) or 0:]
        stream.flush()


def inside(folder):
    """The first process of the small kernel."""
    import ctypes
    import termios
    import tty
    libc = ctypes.CDLL(None, use_errno=True)

    def mount(kind, place, data=""):
        os.makedirs(place, exist_ok=True)
        if libc.mount(kind.encode(), place.encode(), kind.encode(), 0, data.encode()):
            raise OSError(ctypes.get_errno(), f"mount {place}")

    status = 125
    try:
        mount("proc", "/proc")
        mount("sysfs", "/sys")
        mount("devtmpfs", "/dev")
        mount("devpts", "/dev/pts", "ptmxmode=0666,newinstance")
        mount("tmpfs", "/dev/shm", "mode=1777")
        for number, name in enumerate(("fd", "fd/0", "fd/1", "fd/2")):
            os.path.lexists(link := "/dev/" + ("fd", "stdin", "stdout", "stderr")[number]) or os.symlink(f"/proc/self/{name}", link)
        mount("tmpfs", folder + "/tmp", "mode=1777,size=90%")
        job = json.loads(Path(folder, "job").read_text())
        resource.setrlimit(resource.RLIMIT_CORE, job["core"])
        os.dup2(os.open("/dev/null", os.O_RDONLY), 0)
        pipes = []
        for number in (1, 2):  # the lines are terminals, so the command gets pipes: many programs write differently to a terminal
            line = os.open(f"/dev/ttyS{number - 1}", os.O_RDWR | os.O_NOCTTY)
            tty.setraw(line)
            reader, writer = os.pipe()
            os.dup2(writer, number)
            os.close(writer)
            pipes.append((threading.Thread(target=copy, args=(reader, open(line, "wb", 0, closefd=False))), line))
            pipes[-1][0].start()
        sys.path.insert(0, str(Path(__file__).parent))
        from run_rootfs import up
        up("lo")
        os.chdir(job["cwd"])
        try:
            done = subprocess.Popen(job["command"], env={**job["env"], "TMPDIR": folder + "/tmp"}, start_new_session=True)
            while True:  # also collects what the command leaves behind
                pid, code = os.wait()
                if pid == done.pid:
                    code = os.waitstatus_to_exitcode(code)
                    status = code if code >= 0 else 128 - code
                    break
        except OSError as e:
            print(f"with_ipv6: {e}", file=sys.stderr, flush=True)
            status = 127
        try:
            os.kill(-1, signal.SIGKILL)  # what the command left behind, so that the pipes end
        except ProcessLookupError:
            pass
        os.close(1)
        os.close(2)
        for thread, line in pipes:
            thread.join()
            termios.tcdrain(line)
    except BaseException as e:
        Path(folder, "problem").write_text(repr(e))
    Path(folder, "status").write_text(str(status))
    os.sync()
    libc.reboot(0x4321FEDC)


def main():
    if sys.argv[1:2] == ["--inside"]:
        return inside(sys.argv[2])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS)
    ap.add_argument("--mem", type=int, default=2048)
    ap.add_argument("--time", type=float, default=55)
    ap.add_argument("--always", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    if not args.command:
        ap.error("no command given")
    if has_ipv6() and not args.always:
        os.execvp(args.command[0], args.command)
    if not KERNEL.is_file():
        sys.exit(f"this machine has no IPv6, and {KERNEL} does not exist yet. Build it once with tools/ipv6/build.sh")

    folder = Path(tempfile.mkdtemp(prefix="ipv6-"))
    folder.chmod(0o755)  # other users of a run must reach the tmp folder in it
    (folder / "tmp").mkdir()
    run, stopped = None, False
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(130))
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(130))
    try:
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ} | {"TERM": "dumb"}
        (folder / "job").write_text(json.dumps({"command": args.command, "cwd": os.getcwd(), "env": env, "core": resource.getrlimit(resource.RLIMIT_CORE)}))
        start = folder / "init"
        start.write_text(f"#!/bin/sh\nexec '{sys.executable}' -B '{Path(__file__).resolve()}' --inside '{folder}'\n")
        start.chmod(0o755)
        quiet = [os.pipe(), os.pipe()]  # one input for each line, and they never say anything
        ends, copies = [], []
        for stream in (sys.stdout.buffer, sys.stderr.buffer):  # the kernel can only wait for pipes, not for files
            reader, writer = os.pipe()
            ends.append(writer)
            copies.append(threading.Thread(target=copy, args=(reader, stream), daemon=True))
            copies[-1].start()
        options = [f"mem={args.mem}M", "root=/dev/root", "rootfstype=hostfs", "rootflags=/", "rw", f"init={start}", "panic=-1", f"uml_dir={folder}",
                   "seccomp=off",  # the other way is a little faster, but lets a program reach the memory of the small kernel
                   "con=null", "con0=null,fd:1", "ssl=null"] + [f"ssl{n}=fd:{quiet[n][0]},fd:{ends[n]}" for n in (0, 1)]
        shm = os.statvfs("/dev/shm") if os.path.isdir("/dev/shm") else None  # only 64 MB in some containers
        memory = "/dev/shm" if shm and shm.f_bavail * shm.f_frsize > args.mem << 20 else str(folder)
        # In its own namespaces. If this tool is killed, the kernel and everything in it goes too
        seal = ["setpriv", "--pdeathsig", "KILL", "unshare", "--pid", "--net", "--ipc", "--fork", "--kill-child"] + ([] if os.geteuid() == 0 else ["--user", "--map-current-user"])
        with open(folder / "messages", "wb") as messages:
            run = subprocess.Popen([*seal, str(KERNEL), *options], stdin=subprocess.DEVNULL, stdout=messages, stderr=messages,
                                   env={**env, "TMPDIR": memory}, pass_fds=[quiet[0][0], quiet[1][0], *ends], start_new_session=True)
        try:
            run.wait(args.time)
        except subprocess.TimeoutExpired:
            stopped = True
            run.kill()
            run.wait()
        for end in ends:
            os.close(end)
        for each in copies:
            each.join(10)
        problem, status = folder / "problem", folder / "status"
        if problem.exists():
            print(f"with_ipv6: {problem.read_text()}", file=sys.stderr)
        if stopped:
            print(f"with_ipv6: stopped after {args.time:g} seconds (--time)", file=sys.stderr)
            return 124
        if not status.exists():
            last = (folder / "messages").read_text(errors="replace").splitlines()[-8:]
            print("with_ipv6: the small kernel ended before the command did. Its last messages:", *last, sep="\n  ", file=sys.stderr)
            return 125
        return int(status.read_text())
    finally:
        if run and run.poll() is None:
            run.kill()
            run.wait()
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
