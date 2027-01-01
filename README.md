# Hardware and firmware research agents

[Claude Code subagents](https://code.claude.com/docs/en/sub-agents) that share a folder per target, `targets/<target>/`, and read each other's reports.

The first three run in order:

| Agent | Does | Writes |
| --- | --- | --- |
| `initial-target-analysis` | OSINT, datasheets, teardown, chip and debug header identification from board photos | `target.md`, `datasheets/`, `photos/` |
| `firmware-analysis` | Loads firmware into Ghidra correctly; identifies RTOS, libraries and toolchain | `firmware.md`, `ghidra/` |
| `attack-surface` | Finds inputs in Ghidra, recovers protocols, writes code that talks to the device | `attack-surface.md`, `client/` |

Use these when you need them:

| Agent | Does | Writes |
| --- | --- | --- |
| `emulation` | Runs functions, programs or whole systems without the device; tests findings and fuzzes parsers | `emulation.md`, `emulation/` |
| `hardware-access` | Guides UART, JTAG/SWD and flash dumping at the bench; interprets measurements, captures and logs | `hardware.md`, `dumps/`, `captures/` |
| `disclosure-report` | Checks the evidence and drafts a vendor report. Never sends anything | `disclosure/` |

## Use

Run Claude Code in this repository and mention an agent:

```
@agent-initial-target-analysis Acme X100 router, hardware rev B. I own the device. Board photos are in targets/acme-x100/photos/
@agent-firmware-analysis targets/acme-x100, image is firmware/x100_1.2.bin
@agent-attack-surface targets/acme-x100, start with the UART console
@agent-emulation targets/acme-x100, test finding 2 and fuzz the UDP parser
@agent-disclosure-report targets/acme-x100, findings 1 and 2
```

To have one bug explained as a web page, use the skill:

```
/explain-vulnerability finding 2 in targets/acme-x100
```

It covers what the bug is, where the data comes from (with drawings), and the path through the code that leads to it. It is written for readers who have never seen machine code: each code step is described in words, and the page explains common technical terms. The report is a short Markdown file; `page.py` in the skill's folder checks its format and wording and draws the page. The skill works without the rest of this repository.

Subagents cannot ask questions mid-run; they list what they need at the end. For back-and-forth work such as going through board photos or probing a board, make the agent the main conversation:

```bash
claude --agent hardware-access
```

State whether you own the device or are authorised to test it. `attack-surface` and `hardware-access` will not touch live hardware until that is clear.

## Other tools and local models

`AGENTS.md` holds the working rules, the safety rules, and advice for small and local models. `CLAUDE.md` only imports it, so change `AGENTS.md`. The files in `.claude/agents/` are plain Markdown: a tool without Claude Code's subagents can be told to read one and follow it. `guides/local-models/` has settings for Qwen4 35B, Mistral 5 Nano and Qwen3.8 27B, looked up but not tried here yet. `guides/emulation/` holds the details that `emulation.md` points to, so that the file itself stays short.

## Setup

```bash
tools/ghidra.sh setup
```

On Linux x86_64 this installs Ghidra 12.2, JDK 25, [ghidrasql](https://github.com/0xeb/ghidrasql) and [ghidra-mcp](https://github.com/bethington/ghidra-mcp) into `~/ghidra-tools` (`GHIDRA_TOOLS_DIR` changes this). It needs `curl`, `unzip` and [`uv`](https://docs.astral.sh/uv/). On macOS and Windows, follow those projects' own instructions.

```bash
tools/ghidra.sh mcp-start
```

Start the server before Claude Code, then approve `ghidra-mcp` when asked; `.mcp.json` configures it. ghidrasql runs from the command line and needs no approval.

ghidrasql is source-available, not open source: unmodified use is allowed, including commercially, but read its licence before changing it.

Also useful: `binwalk`, `squashfs-tools`, `ubi_reader`, ImageMagick, `qemu-user-static`, and the Python packages `unicorn`, `capstone` and `pyelftools`. `emulation` can also use `qemu-system`, Renode, `afl++` and `unicornafl`; `hardware-access` uses `sigrok-cli`, `openocd` and `flashrom`.

## Running Linux programs from firmware

`tools/run_rootfs.py` runs a program from an unpacked root filesystem, sealed off from your machine. It copies the filesystem, picks the emulator for the processor, can connect a network card to a script of yours, and lists the files that the run made or changed. It needs `qemu-user-static` and Linux 6.7 or newer. Check it with `python3 tools/test_run_rootfs.py` (about 20 seconds, needs `clang` and `lld`).

On a machine without IPv6, such as many cloud sessions, `--ipv6` runs the program in a small Linux kernel that is itself an ordinary program. Build that kernel once with `tools/ipv6/build.sh` (x86-64, about two minutes). `tools/with_ipv6.py` runs any other command in it. Check it with `python3 tools/test_with_ipv6.py` (about 10 seconds).

## Fuzzing

`tools/fuzz_loop.py` is the mutation loop that `emulation` uses. It works with any harness that offers a `run(data)` function, needs no compiler or AFL++, and warns when the harness is slow or leaks state between cases. Check it with `python3 tools/test_fuzz_loop.py` (about 15 seconds).

## Reading code without Ghidra

`tools/disasm.py` prints ARM, Thumb, ARM64 and MIPS code from Linux programs or raw images, with the names of imported functions and the text that the code refers to. It also lists every call of a function and every use of a string. Check it with `python3 tools/test_disasm.py`.

## Ghidra scripts

Both work on any architecture and cover gaps in ghidra-mcp and ghidrasql.

- `FindBaseAddress.java` ranks load addresses for a raw image
- `FindPointerTables.java` finds command, route, opcode and task tables with their handlers

## Testing

Test firmware and answer keys are kept in a separate private repository, so agents cannot read the answers from here. Say "test run" in the prompt and the agents will avoid published writeups where that would give the answer away.

`targets/` is git-ignored because it holds firmware, vendor documents and unpublished findings. Back it up separately.
