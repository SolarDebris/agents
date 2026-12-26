# Hardware and firmware research agents

Three [Claude Code subagents](https://code.claude.com/docs/en/sub-agents) that work as a pipeline. Each reads the previous one's report from `targets/<target>/`.

| Agent | Does | Writes |
| --- | --- | --- |
| `initial-target-analysis` | OSINT, datasheets, teardown, chip and debug header identification from board photos | `target.md`, `datasheets/`, `photos/` |
| `firmware-analysis` | Loads firmware into Ghidra correctly; identifies RTOS, libraries and toolchain | `firmware.md`, `ghidra/` |
| `attack-surface` | Finds inputs in Ghidra, recovers protocols, writes code that talks to the device | `attack-surface.md`, `client/` |

## Use

Run Claude Code in this repository and mention an agent:

```
@agent-initial-target-analysis Acme X100 router, hardware rev B. I own the device. Board photos are in targets/acme-x100/photos/
@agent-firmware-analysis targets/acme-x100, image is firmware/x100_1.2.bin
@agent-attack-surface targets/acme-x100, start with the UART console
```

Subagents cannot ask questions mid-run; they list what they need at the end. For back-and-forth work such as going through board photos, make the agent the main conversation:

```bash
claude --agent initial-target-analysis
```

State whether you own the device or are authorised to test it. `attack-surface` will not touch live hardware until that is clear.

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

Also useful: `binwalk`, `squashfs-tools`, `ubi_reader`, ImageMagick, `qemu-user-static`, and the Python packages `unicorn`, `capstone` and `pyelftools`.

## Ghidra scripts

Both work on any architecture and cover gaps in ghidra-mcp and ghidrasql.

- `FindBaseAddress.java` ranks load addresses for a raw image
- `FindPointerTables.java` finds command, route, opcode and task tables with their handlers

## Testing

Test firmware and answer keys are kept in a separate private repository, so agents cannot read the answers from here. Say "test run" in the prompt and the agents will avoid published writeups where that would give the answer away.

`targets/` is git-ignored because it holds firmware, vendor documents and unpublished findings. Back it up separately.
