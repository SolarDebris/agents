# Fuzzing

## Seeds and engine

- Seeds: valid messages from the protocol notes or captures. Compute checksums in the harness so inputs get past them. Include mutations that lengthen lists, strings and nesting, and that set length fields to 0, the maximum and values that are negative when signed.
- **Engine: `tools/fuzz_loop.py`.** You write `run(data)`; it mutates, runs several workers, tracks coverage, repeats every stop in a new process, and warns about slow harnesses and leaked state. Read its first lines for the use. Any harness will do, also one that is not Unicorn, if it can give a set of visited addresses. Treat each `PROBLEM` line as a fault in your harness and fix it before the next run.
- Do not lose time on AFL++ for bare code: Ubuntu's package has no `afl-qemu-trace`, and `unicornafl` 2.0.2 and 2.1.0 crashed with it when tried. For a CPU without an emulator library, one-shot breakpoints on each block, set through the gdb stub, give coverage.

## Speed

- On a processor that only Ghidra knows, start with that section of `whole-system.md`.
- **Speed first.** Under 100 executions a second, profile `run()` with `cProfile` for a few seconds. The usual causes are below. Fixing them together made two harnesses 4 and 11 times faster; one alone may change little:
  - strings read one byte per `mem_read`. Use `fuzz_loop.cstr`
  - a Python callback on every block or every memory write. Use `fuzz_loop.cover`, and for an overflow hook only the instruction that writes the buffer
  - library calls answered in Python for every character, such as `fgetc` or `tolower`. Write those few in the firmware's own machine code
  - `count=` in `emu_start`, which counts every instruction. Use a generous `timeout=` instead
- After each speed change, check the detector again with the last good length and the first bad one.

## Planted bug

- **Plant a bug and find it with the same settings**, from ordinary seeds. Showing that the detector fires on a hand-made input is not enough. Patch it into a copy of the firmware or add it as a hook in the harness, and say which. Plant one that needs a change the seeds do not have, such as a list one entry too long. One that a seed or the first few inputs hit proves nothing, and a detector that allows too wide an area hides it. Try three random seeds, because one run can be luck. If the bug is not found, call the result a smoke test.

## Explaining stops

- Say what the detector cannot see, such as silent corruption in a whole-system run.
- Afterwards group crashes by cause, minimise one of each, and trace each to a line of code.
- **Never leave a stop unexplained if it needs no login.** Find the exact range of lengths that cause it. If 500 stops the device but 450 and 520 do not, compare the lengths modulo 256: the code may keep only the low byte. An endless loop inside a copy or a pointer helper often means that the copy has overwritten its own pointer, which can let the sender choose where it writes.
