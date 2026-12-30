# Unicorn

## Start and stop

- For a single call, ghidra-mcp's `emulate_function` may do without a harness, if that server is loaded.
- Take addresses, blocks and the calling convention from `firmware.md`. Arguments past the fourth depend on the compiler spec.
- Set the stack pointer, put a return address in mapped memory that holds no code, and stop there. A run that ends anywhere else did not finish: report its PC, never its return value.
- ARM Thumb: set bit 0 of the start address.
- Unicorn does not start under a 1 GB address-space limit. 4 GB is enough.
- Do not name a helper script after a Python module (`dis.py`, `code.py`); it breaks other imports.

## MIPS

- MIPS: Unicorn translates addresses. `0x80000000`-`0xbfffffff` reach physical memory with the top three bits removed, so map and write at `address & 0x1fffffff` while still calling the original address. Otherwise the first fetch fails as unmapped. Pick a CPU model that matches the core.
- **Do not use memory hooks on MIPS.** Use guard pages, canaries and checks at function return. A hook range given as `0x8...` never fires, because hooks take the physical address. Correcting the range is not enough: a hook that fires on a load or store in a branch delay slot makes Unicorn loop or stop at PC 0 with interrupt 20, which looks like a firmware crash.
- MIPS addresses from `0xc0000000` up go through the TLB. Write real entries by running `mtc0` and `tlbwi` first. Keep your return address and stub code in `0x80000000`-`0x9fffffff`, which needs no TLB.
- MIPS16 programs call imports through MIPS16 stubs in the PLT. Do not overwrite those with 32-bit code; put your stub addresses in the GOT slots instead.

## Cortex-M interrupts

- **Cortex-M interrupts** have to be delivered by hand: push the eight registers, set LR to `0xfffffff9` or `0xfffffffd`, and jump to the vector. The return raises an exception in Unicorn; catch it and restore the registers. Deliver only while interrupts are enabled, and try again soon if they are not. `emu_start` returns early at `WFI`. If double-precision instructions are refused, drop `UC_MODE_MCLASS`. Map the bit-band region if the code uses it.

## State, hooks and stubs

- Start each case from a clean snapshot of memory and registers. After a fault, build a new machine: CPU mode flags survive and make later valid cases fail. State left from the previous case creates false results. Check that a memory dump is not all zeros before using it: some QEMU boards return that without an error.
- Let errors in your own Python hooks stop the run. Caught and logged as guest faults, they hide a broken harness.
- After adding a hook to a machine that has already run, call `ctl_flush_tb()`, or old code may skip it.
- If Unicorn itself crashes on a long block without branches, such as an unrolled hash, add a code hook that does nothing over that range.
- Stub hardware access, the RTOS and logging with hooks. Keep a list of every stub and what it returns. **A stub must not hide the thing you are testing.** If the question is whether a service starts, record thread resume as well as create, or run the real scheduler.

## A program with its vendor libraries

- To run a program together with its vendor libraries, load each at its own base, apply the relocations and link the imports yourself. Then hook exported functions such as shell helpers and thread pools: left alone, they run as real code and record nothing. Ghidra's addresses may include a load offset that the file does not have. A jump into zeros or an exception at PC 0 often means the offset was added twice.
