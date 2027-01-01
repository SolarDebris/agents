#!/usr/bin/env python3
"""Checks run_rootfs.py with a tiny made-up firmware, built here for ARM and big-endian MIPS.

Needs clang, lld, and qemu-user-static.
"""
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from with_ipv6 import KERNEL, has_ipv6

RUN = Path(__file__).with_name("run_rootfs.py")
CPUS = {"arm": ["--target=arm-linux-gnueabi", "-marm"], "mips": ["--target=mips-linux-gnu", "-mno-abicalls", "-fno-pic", "-G0"]}
SOURCE = r"""
#ifdef __arm__
enum { EXIT = 1, FORK = 2, READ = 3, WRITE = 4, OPEN = 5, EXECVE = 11, PAUSE = 29, SOCKET = 281, BIND = 282, CONNECT = 283, SETSOCKOPT = 294, RECVMSG = 297, IOCTL = 54 };
enum { CREATE = 0101, DGRAM = 2 };
static long call(long n, long a, long b, long c) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory");
    return r0;
}
static void option(long s, long level, long name, int *value) {
    register long r7 __asm__("r7") = SETSOCKOPT, r0 __asm__("r0") = s, r1 __asm__("r1") = level, r2 __asm__("r2") = name, r3 __asm__("r3") = (long)value, r4 __asm__("r4") = 4;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4) : "memory");
}
__asm__(".globl _start\n_start: mov r0, sp\n bic sp, sp, #7\n bl start\n");
void __aeabi_unwind_cpp_pr0(void) {}
#else
enum { EXIT = 4001, FORK = 4002, READ = 4003, WRITE = 4004, OPEN = 4005, EXECVE = 4011, PAUSE = 4029, SOCKET = 4183, BIND = 4169, CONNECT = 4170, SETSOCKOPT = 4181, RECVMSG = 4177, IOCTL = 4054 };
enum { CREATE = 0x101, DGRAM = 1 };
static long call(long n, long a, long b, long c) {
    register long v0 __asm__("$2") = n, a0 __asm__("$4") = a, a1 __asm__("$5") = b, a2 __asm__("$6") = c, a3 __asm__("$7") = 0;
    __asm__ volatile("syscall" : "+r"(v0), "+r"(a3) : "r"(a0), "r"(a1), "r"(a2) : "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24", "$25", "hi", "lo", "memory");
    return a3 ? -v0 : v0;
}
static void option(long s, long level, long name, int *value) {
    register long v0 __asm__("$2") = SETSOCKOPT, a0 __asm__("$4") = s, a1 __asm__("$5") = level, a2 __asm__("$6") = name, a3 __asm__("$7") = (long)value, four __asm__("$16") = 4;
    __asm__ volatile("addiu $sp, $sp, -32\n sw $16, 16($sp)\n syscall\n addiu $sp, $sp, 32" : "+r"(v0), "+r"(a3) : "r"(a0), "r"(a1), "r"(a2), "r"(four) : "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24", "$25", "hi", "lo", "memory");
}
__asm__(".globl __start\n__start: move $4, $sp\n addiu $sp, $sp, -32\n jal start\n nop\n");
#endif
static void make(const char *path) { call(WRITE, call(OPEN, (long)path, CREATE, 0644), (long)"made", 4); }
__attribute__((noreturn, used)) void start(long *sp) {
    char **argv = (char **)(sp + 1), mode = sp[0] > 1 ? argv[1][0] : 'm', text[64];
    if (mode == '-') make("/tmp/SETUP");                      /* /bin/sh -c ... */
    if (mode == 'm') { call(WRITE, 1, (long)"hello\n", 6); make("/tmp/MARK"); }
    if (mode == 'l') make("/outside/LINK");                   /* a link that leads to a folder of the host */
    if (mode == 'c') *(volatile int *)0 = 1;                  /* crash */
    if (mode == 'd' && call(FORK, 0, 0, 0) == 0) for (;;) call(PAUSE, 0, 0, 0);
    if (mode == 'x') { char *args[] = {"/bin/p", "mark", 0}, *env[] = {0}; call(EXECVE, (long)args[0], (long)args, (long)env); }
    if (mode == 'i') { long n = call(READ, 0, (long)text, 64); call(WRITE, 1, (long)text, n); }
    if (mode == 'u') {                                        /* UDP 9999, answers to 10.0.0.2:8888 */
        struct { unsigned short family; unsigned char port[2], ip[4], rest[8]; } me = {2, {0x27, 0x0f}}, to = {2, {0x22, 0xb8}, {10, 0, 0, 2}};
        int s = call(SOCKET, 2, DGRAM, 0);
        call(BIND, s, (long)&me, 16);
        long n = call(READ, s, (long)text, 64);
        call(CONNECT, s, (long)&to, 16);
        call(WRITE, s, (long)text, n);
    }
    if (mode == '6') {                                        /* the same over IPv6, and is the card that it came in on the real one? */
        static struct { unsigned short family; unsigned char port[2]; int flow; unsigned char ip[16]; int card; } me = {10, {0x27, 0x0f}}, from;
        struct { void *base; long size; } part = {text, 64};
        static struct { void *name; long size; void *parts; long count; int *control; long room; int flags; } message;
        static int on = 1, control[16], card[8];
        int s = call(SOCKET, 10, DGRAM, 0);
        message.name = &from; message.size = 28; message.parts = &part; message.count = 1;
        __builtin_memcpy(card, "eth0", 4);
        call(IOCTL, s, 0x8933, (long)card);
        message.control = control; message.room = sizeof control;
        option(s, 41, 49, &on);
        call(BIND, s, (long)&me, 28);
        long n = call(RECVMSG, s, (long)&message, 0);
        if (control[7] != card[4]) text[0] = '?';
        call(CONNECT, s, (long)&from, 28);
        call(WRITE, s, (long)text, n);
    }
    call(EXIT, 0, 0, 0);
    __builtin_unreachable();
}
"""
PEER = """python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.0.0.2', 8888)); s.settimeout(0.5)
for _ in range(20):
    try:
        s.sendto(b'ping over the cable', ('10.0.0.1', 9999)); print('came back: ' + s.recv(99).decode() + chr(10), end=''); break
    except OSError:
        pass
" """


PEER6 = """python3 -c "
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(('FROM', 0)); s.settimeout(0.5)
for _ in range(20):
    try:
        s.sendto(b'ping over IPv6', ('TO', 9999)); text, who = s.recvfrom(99); print('came back: ' + text.decode() + ' from ' + who[0].split('%')[0] + chr(10), end=''); break
    except OSError:
        pass
" """


def run(*args):
    done = subprocess.run([sys.executable, str(RUN), *map(str, args)], capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout + done.stderr


def running(text):
    """Processes that have TEXT on their command line."""
    found = []
    for folder in Path("/proc").iterdir():
        try:
            if folder.name.isdigit() and text.encode() in (folder / "cmdline").read_bytes():
                found.append(int(folder.name))
        except OSError:
            pass
    return found


def main():
    failed = 0

    def check(name, ok, detail=""):
        nonlocal failed
        failed += not ok
        print("PASS" if ok else "FAIL", name)
        if not ok:
            print(detail)

    with tempfile.TemporaryDirectory(prefix="testroot-") as tmp:
        host = Path(tmp, "host")
        host.mkdir()
        host.chmod(0o777)
        os.chmod(tmp, 0o755)
        Path(tmp, "p.c").write_text(SOURCE)
        os.environ["TMPDIR"] = tmp  # a killed run leaves its copy behind; this way it goes too
        for cpu, flags in CPUS.items():
            root = Path(tmp, cpu)
            for folder in ("bin", "tmp", str(host).lstrip("/")):
                (root / folder).mkdir(parents=True, exist_ok=True)
            name = f"waits-{cpu}-{os.getpid()}"  # easy to find among the processes
            subprocess.run(["clang", *flags, "-nostdlib", "-static", "-ffreestanding", "-fno-stack-protector", "-O1", "-fuse-ld=lld",
                            "-o", root / "bin/p", Path(tmp, "p.c")], check=True)
            for other in ("sh", name):
                os.link(root / "bin/p", root / "bin" / other)
            (root / "outside").symlink_to(host)
            before = sorted(str(p) for p in root.rglob("*"))

            code, out = run(root, "--", "/bin/p", "mark")
            check(f"{cpu} runs a program and lists its file", code == 0 and "hello" in out and "/tmp/MARK  4 bytes, owner 0" in out, out)
            code, out = run(root, "--trace", "--", "/bin/p", "x")
            check(f"{cpu} runs a program that the program starts", "hello" in out and "1 program start(s)" in out, out)
            code, out = run(root, "--", "/bin/p", "crash")
            check(f"{cpu} reports a crash", code == 139 and "SIGSEGV" in out, out)
            code, out = run(root, "--", "/bin/p", "link")
            check(f"{cpu} a link cannot lead to this machine's files", "/LINK  4 bytes" in out and not list(host.iterdir()), out)
            code, out = run(root, "--setup", "anything", "--stdin", Path(tmp, "p.c"), "--out", Path(tmp, cpu + "-out"), "--", "/bin/p", "input")
            check(f"{cpu} runs the setup and passes the input on", "#ifdef" in out and "SETUP" not in out, out)
            code, out = run(root, "--put", f"{Path(tmp, 'p.c')}=/etc/new/p.c", "--out", Path(tmp, cpu + "-out2"), "--", "/bin/p", "mark")
            check(f"{cpu} keeps the changed files", Path(tmp, cpu + "-out2/tmp/MARK").read_text() == "made", out)
            code, out = run(root, "--net", "eth0=10.0.0.1/24", "--peer-net", "10.0.0.2/24", "--wait", "0.5", "--peer", PEER, "--", "/bin/p", "udp")
            check(f"{cpu} talks to the peer over the cable", "came back: ping over the cable" in out, out)
            if has_ipv6() or KERNEL.is_file():
                # big-endian programs cannot answer an fe80:: address: see the note that the tool prints
                source, to, answer = ("::", "ff02::1%peer0", "fe80::1") if cpu == "arm" else ("2001:db8::2", "2001:db8::1", "2001:db8::1")
                code, out = run(root, "--net", "eth0", "--net6", "fe80::1/64", "--net6", "2001:db8::1/64", "--peer-net6", "fe80::2/64",
                                "--peer-net6", "2001:db8::2/64", "--wait", "0.5", "--peer", PEER6.replace("FROM", source).replace("TO", to), "--", "/bin/p", "6")
                check(f"{cpu} talks to the peer over IPv6", f"came back: ping over IPv6 from {answer}\n" in out, out)
                code, out = run(root, "--ipv6", "--out", Path(tmp, cpu + "-out7"), "--", "/bin/p", "mark")
                check(f"{cpu} lists and keeps files in an IPv6 run", code == 0 and "1 file(s)" in out and "/tmp/MARK  4 bytes, owner 0" in out
                      and Path(tmp, cpu + "-out7/tmp/MARK").read_text() == "made", out)
                code, out = run(root, "--ipv6", "--", "/bin/p", "crash")
                check(f"{cpu} reports a crash in an IPv6 run", code == 139 and "SIGSEGV" in out, out)
            else:
                print(f"SKIP {cpu} IPv6: this machine has none, and tools/ipv6/build.sh was not run")
            start = time.time()
            code, out = run(root, "--time", "2", "--", f"/bin/{name}", "daemon")
            check(f"{cpu} stops what stays behind", "stopped after 2 seconds" in out and time.time() - start < 10 and not running(name), out)
            tool = subprocess.Popen([sys.executable, str(RUN), str(root), "--", f"/bin/{name}", "daemon"], stdout=subprocess.DEVNULL)
            for _ in range(50):
                time.sleep(0.1)
                if len(running(name)) > 3:
                    break
            time.sleep(0.5)
            seen = len(running(name))
            os.kill(tool.pid, signal.SIGKILL)
            tool.wait()
            for _ in range(50):  # the kernel needs a moment
                if not running(name):
                    break
                time.sleep(0.1)
            check(f"{cpu} nothing survives when the tool itself is killed", seen > 1 and not running(name), f"{seen} before, {running(name)} after")
            check(f"{cpu} leaves ROOT as it was", before == sorted(str(p) for p in root.rglob("*")))
    print(f"{failed} failed" if failed else "all passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
