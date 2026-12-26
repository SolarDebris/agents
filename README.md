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

## Requirements

Ghidra and its JDK, with `GHIDRA_INSTALL_DIR` set. Also useful: `binwalk`, ImageMagick, Python 3, and a cross-compiler for the target.

`ghidra_scripts/` has two headless scripts, tested with Ghidra 11.4.2: `SeedCortexM.java` (sets up a raw Cortex-M image so analysis finds code) and `DumpFunctions.java` (dumps all decompilation to a file).

`targets/` is git-ignored because it holds firmware, vendor documents and unpublished findings. Back it up separately.
