#!/usr/bin/env python3
"""Run a Linux program from unpacked firmware, sealed off from this machine.

    run_rootfs.py ROOT [options] -- PROGRAM [ARGS...]

ROOT is the unpacked root filesystem. The program runs under qemu-user in a fresh copy of it, as
root of its own namespaces, with no way to the network. Programs that it starts run too. When it
ends, everything it started is stopped, and the files it made or changed are listed.

    --setup 'COMMANDS'      first run these in the firmware's own /bin/sh
    --put FILE=/PLACE       copy a file from this machine to that place. Repeat for more
    --env NAME=VALUE        environment variable. Nothing else is passed on
    --stdin FILE            what the program reads as its input
    --net NAME[=ADDR/BITS]  give it a network card, for example br0=192.168.1.1/24
    --peer 'COMMAND'        run this on this machine's side of the cable, as an ordinary host program
    --peer-net ADDR/BITS    address of that side. Its card is called peer0
    --ipv6                  the run needs IPv6. Also works on a machine without it: see tools/with_ipv6.py
    --net6 ADDR/BITS        IPv6 address for the card of --net, for example fe80::1/64. Repeat for more
    --peer-net6 ADDR/BITS   the same for the other side. Without an fe80:: address here, a card picks one
    --wait SECONDS          how long the program gets to start before the peer runs (default 2)
    --pcap FILE             save the traffic on the cable
    --trace                 record the system calls of every process, and list the programs started
    --time SECONDS          stop after this long (default 50)
    --out DIR               keep the made and changed files there. DIR must not exist yet

With --peer, the run ends when the peer is done. Without it, when the last program has ended.

Needs: qemu-user-static, and Linux 6.7 or newer. Run it as root if you can: files then keep their
owners, and root in the run is an ordinary user on this machine.
"""
import argparse
import ctypes
import fcntl
import ipaddress
import os
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from with_ipv6 import has_ipv6

LIBC = ctypes.CDLL(None, use_errno=True)
NEWNS, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET = 0x20000, 0x4000000, 0x8000000, 0x10000000, 0x20000000, 0x40000000
REC_PRIVATE, BIND = 0x44000, 0x1000
SHIFT = 100000  # root in the run is this user on the host
CPUS = {(40, 1, 1): "arm", (40, 1, 2): "armeb", (183, 2, 1): "aarch64", (8, 1, 1): "mipsel", (8, 1, 2): "mips",
        (8, 2, 1): "mips64el", (8, 2, 2): "mips64", (20, 1, 2): "ppc", (21, 2, 1): "ppc64le", (243, 1, 1): "riscv32",
        (243, 2, 1): "riscv64", (42, 1, 1): "sh4"}


def check(result, what):
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, f"{what}: {os.strerror(code)}")


def mount(source, target, kind=None, flags=0, data=None):
    enc = lambda t: None if t is None else str(t).encode()
    check(LIBC.mount(enc(source), enc(target), enc(kind), flags, enc(data)), f"mount {target}")


def inside(root, path):
    """The file that PATH means for a program in ROOT, following links as it would. None if missing."""
    parts, done, hops = [p for p in path.split("/") if p], [], 0
    while parts:
        part = parts.pop(0)
        if part in (".", ".."):
            done = done[:-1] if part == ".." else done
            continue
        here = Path(root, *done, part)
        if here.is_symlink():
            hops += 1
            if hops > 40:
                return None
            target = os.readlink(here)
            done = [] if target.startswith("/") else done
            parts = [p for p in target.split("/") if p] + parts
        elif here.exists():
            done.append(part)
        else:
            return None
    return Path(root, *done)


def cpu(root, program):
    """The line that tells the kernel which emulator runs the firmware's programs."""
    for name in (program, "/bin/busybox", "/bin/sh", "/sbin/init", "/bin/ls"):
        file = inside(root, name) if name.startswith("/") else None
        head = file.open("rb").read(20) if file and file.is_file() else b""
        if head[:4] == b"\x7fELF" and len(head) == 20:
            machine = struct.unpack("<H" if head[5] == 1 else ">H", head[18:20])[0]
            kind = CPUS.get((machine, head[4], head[5]))
            if not kind:
                sys.exit(f"{name} is for processor number {machine}, which this tool does not know")
            qemu = shutil.which(f"qemu-{kind}-static") or sys.exit(f"qemu-{kind}-static is not installed")
            # Bytes 7 and 8 (kind of system) differ between firmwares, and so does the last bit of the file type
            magic = head[:7] + bytes(9) + head[16:20]
            little = head[5] == 1
            magic = magic[:16] + (b"\x02\x00" if little else b"\x00\x02") + magic[18:]
            mask = b"\xff" * 7 + b"\0\0" + b"\xff" * 7 + (b"\xfe\xff" if little else b"\xff\xfe") + b"\xff\xff"
            hexed = lambda b: "".join(f"\\x{c:02x}" for c in b)
            return f":firmware:M::{hexed(magic)}:{hexed(mask)}:{qemu}:F"
    sys.exit("found no program to tell the processor from. Is ROOT the root of the filesystem?")


def fresh_copy(root, work):
    """Copy ROOT without its device files, and hand it to the user that is root in the run."""
    done = subprocess.run(["cp", "-a", "--reflink=auto", f"{root}/.", str(work)], capture_output=True, text=True)
    if done.returncode:
        print("copy: " + done.stderr.strip()[-300:], file=sys.stderr)
    seen = set()  # hard links: one file, several names
    for folder, folders, files in os.walk(work):
        for name in folders + files:
            path = os.path.join(folder, name)
            info = os.lstat(path)
            if info.st_ino in seen:
                continue
            seen.add(info.st_ino)
            if stat.S_ISCHR(info.st_mode) or stat.S_ISBLK(info.st_mode):
                os.unlink(path)
            elif os.geteuid() == 0:
                os.lchown(path, info.st_uid + SHIFT, info.st_gid + SHIFT)
                if not stat.S_ISLNK(info.st_mode):
                    os.chmod(path, stat.S_IMODE(info.st_mode))  # lchown drops setuid bits
    if os.geteuid() == 0:
        os.chown(work, SHIFT, SHIFT)
    os.chmod(work, 0o755)


def card(tap, name, address=None, six=None, number=0):
    """Turn an opened /dev/net/tun into a network card. It lands in the namespace in which the file was opened."""
    if number:
        fcntl.ioctl(tap, 0x400454DA, struct.pack("i", number))
    fcntl.ioctl(tap, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x1002))
    if six is not None:
        settings = Path(f"/proc/sys/net/ipv6/conf/{name}")
        (settings / "accept_dad").write_text("0")
        if any(ipaddress.IPv6Interface(a).is_link_local for a in six):
            (settings / "addr_gen_mode").write_text("1")  # no second fe80:: address that it picks itself
    up(name, address)
    if six:
        add6(name, six)


def up(name, address=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if address:
        ip, _, bits = address.partition("/")
        mask = (0xFFFFFFFF << (32 - int(bits or 24))) & 0xFFFFFFFF
        fcntl.ioctl(s, 0x8916, struct.pack("16sH2x4s8x", name.encode(), 2, socket.inet_aton(ip)))
        fcntl.ioctl(s, 0x891C, struct.pack("16sH2x4s8x", name.encode(), 2, struct.pack(">I", mask)))
    flags = struct.unpack("16xH14x", fcntl.ioctl(s, 0x8913, struct.pack("16s16x", name.encode())))[0]
    fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", name.encode(), flags | 0x41))
    s.close()


def add6(name, addresses):
    """Give a card IPv6 addresses."""
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        for address in addresses:
            ip, _, bits = address.partition("/")
            fcntl.ioctl(s, 0x8916, struct.pack("16sIi", socket.inet_pton(socket.AF_INET6, ip), int(bits or 64), socket.if_nametoindex(name)))


def cable(a, b, pcap):
    """Carry packets between two cards, for as long as the run lasts."""
    while True:
        for end in select.select([a, b], [], [])[0]:
            packet = os.read(end, 65536)
            if pcap:
                now = time.time()
                pcap.write(struct.pack("<4I", int(now), int(now % 1 * 1e6), len(packet), len(packet)) + packet)
                pcap.flush()
            try:
                os.write(b if end == a else a, packet)
            except OSError:
                pass


def spawn(action):
    """Run ACTION in a child process."""
    pid = os.fork()
    if pid:
        return pid
    try:
        action()
    except SystemExit as e:
        os._exit(e.code if isinstance(e.code, int) else 1)
    except BaseException as e:
        print(f"run_rootfs: {e}", file=sys.stderr, flush=True)
    os._exit(125)


def told(code):
    if code < 0 or code > 128 and code - 128 in set(signal.Signals):
        number = -code if code < 0 else code - 128
        return f"killed by signal {number} ({signal.Signals(number).name})"
    return f"exit status {code}"


def first_process(args, work, line, puts, data, pcap, user, cards, report, answer):
    """Process 1 of the run: sets everything up, starts the programs and waits for them."""
    LIBC.prctl(1, signal.SIGKILL)
    mount("none", "/", None, REC_PRIVATE)
    mount("proc", "/proc", "proc")
    up("lo")
    env = {"PATH": "/sbin:/usr/sbin:/bin:/usr/bin", "HOME": "/", "TERM": "dumb"}
    env.update(e.split("=", 1) for e in args.env)
    wire = peer = None
    if args.net:
        own, end, theirs, far = cards
        name, _, address = args.net.partition("=")
        big = args.ipv6 and re.search("qemu-(armeb|mips|mips64|ppc)-static", line)
        if big:
            print("note: under this emulator, big-endian firmware cannot answer a sender with an fe80:: address. "
                  "Let the peer send from another one, such as 2001:db8::2", flush=True)
        # Also, qemu-user 8.2 does not turn around the card's number in IPV6_PKTINFO, so such firmware would see
        # a card that does not exist. This number is the same in both directions
        card(end, name, address, args.net6 if args.ipv6 else None, 0x01000001 if big else 0)
        check(LIBC.setns(theirs, NEWNET), "setns")
        up("lo")
        card(far, "peer0", args.peer_net, args.peer_net6 if args.ipv6 else None)
        go = os.pipe()

        def other_side():
            check(LIBC.unshare(NEWNS), "unshare")  # keeps its view of this machine's files
            os.write(ready[1], b"1")  # only now may the rest move on to the firmware's files
            os.read(go[0], 1)
            time.sleep(args.wait)
            done = subprocess.run(["/bin/sh", "-c", args.peer], stdin=subprocess.DEVNULL)
            print(f"peer: {told(done.returncode)}", flush=True)
            if done.returncode in (2, 126, 127) and not user:
                print(f"peer: it runs as user {SHIFT}, who must be allowed to read its files", flush=True)

        ready = os.pipe()
        peer = spawn(lambda: (other_side(), sys.exit(0))) if args.peer else None
        if peer:
            os.read(ready[0], 1)
        wire = spawn(lambda: cable(end, far, pcap))
        check(LIBC.setns(own, NEWNET), "setns")

    mount(work, work, None, BIND)
    for name in ("proc", "dev"):
        place = work / name
        if place.is_symlink() or not place.is_dir():
            place.unlink(missing_ok=True)
            place.mkdir()
    mount("proc", work / "proc", "proc")
    try:  # mounted here and not in the old root: the entry goes when its last mount does
        mount("none", work / "proc/sys/fs/binfmt_misc", "binfmt_misc")
        (work / "proc/sys/fs/binfmt_misc/register").write_text(line)
    except OSError as e:
        sys.exit(f"this kernel does not allow binfmt_misc here ({e}). It needs Linux 6.7 or newer")
    mount("none", work / "dev", "tmpfs", 0, "mode=755")
    for name in ("null", "zero", "full", "random", "urandom", "tty"):
        (work / "dev" / name).touch()
        mount(f"/dev/{name}", work / "dev" / name, None, BIND)
    os.chdir(work)  # from here on, links in the firmware cannot lead to this machine's files
    check(LIBC.pivot_root(b".", b"."), "pivot_root")
    check(LIBC.umount2(b".", 2), "umount")
    os.chdir("/")
    for folder in ("/tmp", "/var/run", "/var/log", "/var/lock"):
        try:
            os.makedirs(os.path.realpath(folder), exist_ok=True)
        except OSError:
            pass
    os.chmod(os.path.realpath("/tmp"), 0o1777)
    for place, content, mode in puts:
        os.makedirs(os.path.dirname(os.path.realpath(place)), exist_ok=True)
        if os.path.islink(place):
            os.unlink(place)
        Path(place).write_bytes(content)
        os.chmod(place, mode)
    if args.setup:
        status = subprocess.run(["/bin/sh", "-c", args.setup], env=env, stdin=subprocess.DEVNULL).returncode
        if status:
            print(f"setup: exit status {status}", flush=True)
    if args.trace:
        os.makedirs("/tmp/trace", exist_ok=True)
        env.update(QEMU_STRACE="1", QEMU_LOG_FILENAME="/tmp/trace/%d")

    def program():
        os.setsid()
        os.dup2(data.fileno(), 0)
        os.execvpe(args.program[0], args.program, env)

    os.write(report, b"s")
    os.read(answer, 1)  # the list of files before the run is ready
    main = spawn(program)
    code = 0
    if peer:
        os.write(go[1], b"1")
    while True:
        try:
            pid, status = os.wait()
        except ChildProcessError:
            break
        if pid == main:
            code = os.waitstatus_to_exitcode(status)
            print(f"program: {told(code)}", flush=True)
        if pid == peer or not peer and not {p for p in os.listdir("/proc") if p.isdigit()} - {"1", str(wire)}:
            break
    os._exit(code if code >= 0 else 128 - code)


def changes(work, before):
    """Files that are new or were changed during the run, as paths in the firmware."""
    for folder, _, files in os.walk(work):
        for name in files:
            path = Path(folder, name)
            info = path.lstat()
            if not stat.S_ISCHR(info.st_mode) and before.get(str(path)) != (info.st_mtime_ns, info.st_size, info.st_ino):
                yield path, info


def snapshot(work):
    found = {}
    for folder, _, files in os.walk(work):
        for name in files:
            info = os.lstat(os.path.join(folder, name))
            found[os.path.join(folder, name)] = (info.st_mtime_ns, info.st_size, info.st_ino)
    return found


def started(work):
    """The programs that the run started, from the recorded system calls."""
    folder = inside(work, "/tmp/trace")
    for file in sorted(folder.iterdir(), key=lambda f: int(f.name) if f.name.isdigit() else 0) if folder else []:
        for line in file.open(errors="replace"):
            if "execve(" in line:
                yield line.strip()[:300]


def asked_for_ipv6(work):
    folder = inside(work, "/tmp/trace")
    return any("socket(PF_INET6" in line for file in folder.iterdir() for line in file.open(errors="replace")) if folder else False


def in_small_kernel(args):
    """Run this tool again in the kernel of with_ipv6.py. Copying many files is slow there, so that is done here."""
    print("run_rootfs: no IPv6 on this machine, so this runs in the small kernel of tools/with_ipv6.py", file=sys.stderr, flush=True)
    top = Path(tempfile.mkdtemp(prefix="rootfs-"))
    os.chmod(top, 0o755)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(130))
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(130))
    run = None
    try:
        (top / "root").mkdir()
        fresh_copy(args.root.resolve(), top / "root")
        tool = [sys.executable, "-B", str(Path(__file__).with_name("with_ipv6.py")), "--time", str(args.time + 30)]
        run = subprocess.Popen([*tool, sys.executable, "-B", sys.argv[0], f"--copied={top}/root", *sys.argv[1:]])
        return run.wait()
    finally:
        if run and run.poll() is None:
            run.terminate()
            run.wait()
        shutil.rmtree(top, ignore_errors=True)


def main():
    global SHIFT
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS)
    ap.add_argument("root", type=Path)
    for name in ("--net6", "--peer-net6"):
        ap.add_argument(name, action="append", default=[])
    ap.add_argument("--ipv6", action="store_true")
    ap.add_argument("--copied", type=Path, help=argparse.SUPPRESS)  # only used by this tool itself, in the small kernel
    for name in ("--setup", "--stdin", "--net", "--peer", "--peer-net", "--pcap", "--out"):
        ap.add_argument(name)
    ap.add_argument("--put", action="append", default=[])
    ap.add_argument("--env", action="append", default=[])
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--wait", type=float, default=2)
    ap.add_argument("--time", type=float, default=50)
    ap.add_argument("program", nargs="+")
    args = ap.parse_args()
    if not args.root.is_dir():
        ap.error(f"{args.root} is not a folder")
    if (args.peer or args.peer_net or args.net6 or args.peer_net6 or args.pcap) and not args.net:
        ap.error("--peer, --peer-net, --net6, --peer-net6 and --pcap need --net")
    for address in args.net6 + args.peer_net6:
        try:
            ipaddress.IPv6Interface(address)
        except ValueError as e:
            ap.error(str(e))
    args.ipv6 = args.ipv6 or bool(args.net6 or args.peer_net6)
    if args.out and os.path.lexists(args.out):
        ap.error(f"{args.out} exists already. Give each run its own folder")
    puts = []
    for item in args.put:
        source, _, place = item.rpartition("=")
        if not source or not place.startswith("/"):
            ap.error("--put wants FILE=/PLACE")
        if not os.path.isfile(source):
            ap.error(f"no such file: {source}")
        puts.append((place, Path(source).read_bytes(), stat.S_IMODE(os.stat(source).st_mode)))
    if args.stdin and not os.path.exists(args.stdin):
        ap.error(f"no such file: {args.stdin}")
    for item in args.env:
        if "=" not in item:
            ap.error("--env wants NAME=VALUE")
    if args.ipv6 and not has_ipv6():
        return in_small_kernel(args)
    if args.pcap:
        Path(args.pcap).write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    pcap = open(args.pcap, "ab") if args.pcap else None
    data = open(args.stdin or "/dev/null", "rb")
    line = cpu(args.root, args.program[0])

    top = Path(tempfile.mkdtemp(prefix="rootfs-"))
    os.chmod(top, 0o755)
    work = top / "root"
    work.mkdir()
    child, one, code = None, None, 0
    stop = lambda *_: sys.exit(130)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    layer = work  # where changes end up
    try:
        if args.copied:
            SHIFT = args.copied.stat().st_uid
            layer = top / "changes"
            for folder in (layer, top / "empty"):
                folder.mkdir()
            os.chown(layer, SHIFT, SHIFT)
            mount("overlay", work, "overlay", 0, f"lowerdir={args.copied},upperdir={layer},workdir={top}/empty")
        else:
            fresh_copy(args.root.resolve(), work)
        ask, answer, report = os.pipe(), os.pipe(), os.pipe()
        user = os.geteuid()

        def sealed():
            LIBC.prctl(1, signal.SIGKILL)
            check(LIBC.unshare(NEWUSER | NEWNS | NEWUTS | NEWIPC | NEWPID | NEWNET), "unshare")
            cards = []
            if args.net:  # opened before the change of user, because the file is often root's alone
                net = lambda: os.open("/proc/self/ns/net", os.O_RDONLY)
                tap = lambda: os.open("/dev/net/tun", os.O_RDWR)  # some machines allow this only to root
                cards = [net(), tap()]
                check(LIBC.unshare(NEWNET), "unshare")
                cards += [net(), tap()]
                check(LIBC.setns(cards[0], NEWNET), "setns")
            os.write(ask[1], b"1")
            os.read(answer[0], 1)
            if not user:
                os.setgroups([])
            os.setgid(0)
            os.setuid(0)
            LIBC.prctl(1, signal.SIGKILL)  # the change of user switched it off
            os.close(report[0])
            one = spawn(lambda: first_process(args, work, line, puts, data, pcap, user, cards, report[1], answer[0]))
            os.close(report[1])
            os.write(ask[1], struct.pack("I", one))
            os._exit(os.waitstatus_to_exitcode(os.waitpid(one, 0)[1]) & 0xFF)

        child = spawn(sealed)
        os.close(report[1])
        os.close(ask[1])  # so that reading ends when the child does
        if os.read(ask[0], 1) != b"1":
            sys.exit("could not seal off the run." + (" With --ipv6 it may work: root rights are not needed then" if user and not args.ipv6 else ""))
        if user:
            Path(f"/proc/{child}/setgroups").write_text("deny")
            Path(f"/proc/{child}/uid_map").write_text(f"0 {user} 1")
            Path(f"/proc/{child}/gid_map").write_text(f"0 {os.getegid()} 1")
        else:
            Path(f"/proc/{child}/uid_map").write_text(f"0 {SHIFT} 65536")
            Path(f"/proc/{child}/gid_map").write_text(f"0 {SHIFT} 65536")
        os.write(answer[1], b"1")
        one = struct.unpack("I", os.read(ask[0], 4))[0]
        before, ready = {}, False
        if os.read(report[0], 1) == b"s":
            ready = True
            before = snapshot(layer)
            os.write(answer[1], b"1")
        end = time.time() + args.time
        while time.time() < end:
            pid, status = os.waitpid(child, os.WNOHANG)
            if pid:
                child, code = None, os.waitstatus_to_exitcode(status)
                break
            time.sleep(0.05)
        else:
            print(f"stopped after {args.time:g} seconds (--time)")
    finally:
        if child:
            try:
                # The kernel ends process 1 only after everything else in the run, so this waits for all of it
                os.kill(one or child, signal.SIGKILL)
                os.waitpid(child, 0)
            except (ProcessLookupError, ChildProcessError):
                pass
        try:
            if sys.exc_info()[0] is None:
                made = [(p, i) for p, i in changes(layer, before) if "/tmp/trace/" not in str(p)] if ready else []
                print(f"{len(made)} file(s) made or changed" + (":" if made else ""))
                for path, info in made[:40]:
                    print(f"  /{path.relative_to(layer)}  {info.st_size} bytes, owner {info.st_uid - (user or SHIFT)}")
                if args.trace:
                    runs = list(started(work))
                    print(f"{len(runs)} program start(s) recorded:")
                    print("\n".join("  " + r for r in runs[:40]))
                    if not has_ipv6() and asked_for_ipv6(work):
                        print("The program asked for IPv6, which this machine does not have. Try again with --ipv6")
                if args.out:
                    for path, info in changes(layer, before):
                        if stat.S_ISREG(info.st_mode):
                            place = Path(args.out, path.relative_to(layer))
                            place.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copyfile(path, place, follow_symlinks=False)
        finally:
            shutil.rmtree(top, ignore_errors=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
