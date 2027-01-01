# One Linux program with qemu-user

## Start with the launcher

`tools/run_rootfs.py` does everything under "Isolation" and "Exec format error" below. It copies the root filesystem, runs the program in the copy, sealed off, stops everything afterwards and lists the files that the run made or changed. Each run starts fresh.

```sh
python3 tools/run_rootfs.py ROOT --trace -- /bin/program arguments
```

For a server or a network client, add a card and something on the other end of the cable. That can be any script of yours:

```sh
python3 tools/run_rootfs.py ROOT --net br0=192.168.1.1/24 --peer-net 192.168.1.50/24 --peer 'python3 /path/client.py' --setup 'mkdir -p /tmp/run' -- /usr/sbin/server -f
```

- `--setup` runs in the firmware's own shell, for settings and folders that the boot scripts make. `--put FILE=/PLACE` adds a file or replaces one.
- A marker file shows up in the list at the end, so a command injection needs no other proof. Run the same input once with a harmless value as a control.
- The peer starts after `--wait` seconds. An open port does not mean that the server is ready: have the peer repeat an ordinary request until it gets an ordinary answer, and only then send the test.
- After `ulimit -c unlimited`, a crash also leaves a `qemu_*.core` file in the list, even if the program that crashed was started by another one.

**IPv6.** Add `--ipv6`, or addresses for both ends. Do not write a stand-in for IPv6 sockets, and do not change the program to use IPv4:

```sh
python3 tools/run_rootfs.py ROOT --net eth0 --net6 fe80::1/64 --peer-net6 fe80::2/64 --peer 'python3 /path/client.py' -- /usr/sbin/client6 eth0
```

- On a machine without IPv6, the run happens in a small Linux kernel that is itself an ordinary program. Build it once with `tools/ipv6/build.sh`, which takes about two minutes. Root rights are not needed.
- Programs start about ten times slower there, so give the peer and `--time` more room. Three runs at once took 24 to 33 seconds each, of which the peer used 14.
- In the peer, name the card with a link-local or multicast address: `('ff02::1:2%peer0', 547)`.
- Big-endian firmware cannot answer a sender with an `fe80::` address under qemu-user 8.2, because the emulator turns the card's number around wrongly. Let the peer send from an address such as `2001:db8::2`. Programs that send with `IPV6_PKTINFO` are not affected.
- For a harness of your own, `tools/with_ipv6.py COMMAND` runs any command in that kernel. Create a cable for big-endian firmware with card number `0x01000001`, which is the same in both directions.

Write your own launcher only if this one cannot do what you need, and then read on.

## Isolation

- With `unshare --pid`, add `--mount-proc`. Without it, a process listing inside the run shows everything on the host. A chroot inside needs its own `proc` mount as well.
- `unshare --map-root-user` forbids `setgroups()`. A server that drops its rights then quits, often without a message. If that happens, create the user namespace yourself and write a full uid and gid map from outside it.
- In a user namespace, bind-mounting the host's `/dev` fails. Mount a tmpfs with `mode=755` there and bind `null`, `zero`, `urandom` and `random` one by one.
- In a user namespace, folders owned by other users, often `/tmp`, are not writable. Give the run its own `/tmp`, or a working command injection looks like a failed one.
- Do not write into the root filesystem from outside. Its links, such as `/var/run -> /run`, then lead to this machine's own folders. Change into it first (`chroot`), then write.
- `ulimit -v` breaks `qemu-user`; limit memory another way. Output from a killed program may be lost unless it has a terminal, so use a pty.
- If the host has no `ip` command, use the image's own `ifconfig`; if it has neither, set addresses with `ioctl`. If the machine has no IPv6, see "Start with the launcher".

## Start it

- Use the interpreter that matches the CPU and endianness, and run inside the extracted root filesystem.
- Start with `env -i`, so host variables do not leak in.
- Settings and files on disk also carry over from one case to the next. Start each case from a fresh copy of the filesystem and settings.
- Expect missing devices, `/proc`, NVRAM, shared memory and helper daemons. Trace system calls to see what the program is waiting for, and supply the least that lets it go on. Prefer the image's shipped defaults. If the settings library (`libnvram` or similar) needs raw flash, replace it with a small `LD_PRELOAD` library that keeps one file per key, and say so in the report.

## Programs that it starts: "Exec format error"

- `system()` and `popen()` start other ARM or MIPS programs, which needs `binfmt_misc`. Mount and register it inside the run's own user namespace, never on the host. Many router programs have a non-zero ABI version in ELF byte 8, which the usual masks reject with "Exec format error", so mask out bytes 7 and 8. First, inside the namespace:

  ```sh
  mount -t binfmt_misc none /proc/sys/fs/binfmt_misc
  ```

  For little-endian ARM:

  ```sh
  printf '%s' ':arm:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-arm-static:F' > /proc/sys/fs/binfmt_misc/register
  ```

  For ARM 64-bit:

  ```sh
  printf '%s' ':arm64:M::\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00:\xff\xff\xff\xff\xff\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-aarch64-static:F' > /proc/sys/fs/binfmt_misc/register
  ```

  For big-endian MIPS:

  ```sh
  printf '%s' ':mipsbe:M::\x7fELF\x01\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x08:\xff\xff\xff\xff\xff\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff:/usr/bin/qemu-mips-static:F' > /proc/sys/fs/binfmt_misc/register
  ```

  For little-endian MIPS:

  ```sh
  printf '%s' ':mipsel:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x08\x00:\xff\xff\xff\xff\xff\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-mipsel-static:F' > /proc/sys/fs/binfmt_misc/register
  ```

## It quits, hangs or does not load

- A daemon can segfault during start-up (TLS setup, certificate loading, option parsing) only because it was launched without the arguments and files its init script passes it. Read that script for the exact flags, certificates and paths before deciding an early crash is a finding.
- If a program in a newer build starts and quits, look at its `main()` before anything else. It may have been switched off on purpose.
- A daemon that exits at once may be waiting for a semaphore or shared memory that another program creates at boot. Find the key with `QEMU_STRACE=1`, then create it inside the run's own IPC namespace.
- In a new IPC namespace the first shared memory segment gets number 0, which some programs take for an error. Create one unused segment first.
- A library the firmware keeps on device flash, not in the update image, often appears as a symlink the unpacker redirected to `/dev/null` for safety. Replace it with a small stub, but **unlink the path first**: writing onto the symlink follows it to the host's `/dev/null`, so your stub silently disappears and the program still fails to load it.
- A program built for a very old kernel may pass sizes that a current one refuses. If `QEMU_STRACE=1` shows "Invalid argument" for a call that must work, look at the size or flag it passes, and patch the copy. Say so in the report.
- If the system call trace stops early, the program has closed its error output. Send the trace to a file with `qemu-<arch>-static -strace -D FILE`.
- Under gdb, OpenSSL's check of the processor stops with SIGILL. `handle SIGILL nostop noprint pass` lets it go on.
- With `qemu-user` the stack may end just above the function under test. A long overflow then faults at that end first and looks like a different crash. An environment variable of 12,000 bytes moves the end away.
- To see every command that a daemon starts, also after it goes to the background, set `QEMU_STRACE=1` and `QEMU_LOG_FILENAME=/tmp/trace.%d` (one file per process) and look for `execve`.

## Logins and refused requests

- **Do not test logins from `127.0.0.1`.** Many device web servers ask for no password there. Add a second address inside the run's own network namespace and send requests from it. If loopback does skip the login, note it: a program on the device that passes outside requests on would then bypass the password.
- If every request is refused, even a correct login, find the filter first. Web servers on devices may want HTTPS, a matching `Host` and `Referer`, a token from the last reply, or a hashed password. The device's own login page shows the form.

## Building an LD_PRELOAD library

- Without a cross compiler: `clang --target=<arch> -nostdlib -shared -fuse-ld=lld -Wl,--hash-style=sysv`. Without the last option, uClibc ignores the library without a word.
- Old uClibc also ignores constructors, so link with `-Wl,-init=`.
- Have it print one line to show that it is loaded.

## MIPS: SIGBUS and threads

- MIPS: `qemu-user` stops with SIGBUS on unaligned loads and stores, which the device's kernel would carry out. Fix them up from gdb, and count them. It also refuses the threads of old C libraries (LinuxThreads): `clone()` fails. The stronger way round it is a small `LD_PRELOAD` library that adds `CLONE_THREAD` to `clone()` and sends `getpid` and `kill` to `gettid` and `tkill`, so that the real threads run. Repeat such runs several times, because they can be unstable. The weaker way is to jump to the worker function yourself and say that no other thread runs. A `SIGBUS` handler in the same library can do the unaligned accesses.

## One big program that needs the hardware

- **One big program that needs the hardware**: first try its own `main()` with only the failing library calls stubbed, which is the strongest evidence. If that does not get far, replace only its `main()` with a small `LD_PRELOAD` library that sets up the state and calls the real request dispatcher. The real libraries, allocator and checks then stay in the path, which is stronger evidence than calling one handler.
