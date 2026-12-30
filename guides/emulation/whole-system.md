# Whole systems, and CPUs without an emulator

## A small machine of your own

Full-system emulation of an unsupported chip can take days. Do not start it when a function-level harness would settle the question. Check first whether the emulator has the board (`qemu-system-<arch> -M help`). If it has the CPU but not the board, a small machine of your own often gets through boot: Unicorn, or a generic QEMU board driven through its gdb stub, with only the registers the firmware polls. For a CPU Unicorn lacks, such as Xtensa or OpenRISC, use QEMU that way.

- The whole firmware on its own board model is worth trying on small chips. Its real network code then decides where requests land in memory.
- **An input pin that reads 0 may mean "button pressed".** If settings or logins vanish by themselves, or the log repeats the start-up lines, the firmware may be restoring its defaults because your model holds down the reset button. Find the pin it polls and set it to "released".
- A delay loop and a halt look the same from the program counter. Before you report that the firmware stopped, read the loop and see what it waits for.

## QEMU system

- Xtensa without a matching board: `qemu-system-xtensa -M sim -cpu de233_fpu -m 1200M` has register windows and runs ESP32 code. With less memory, ESP32 addresses are missing. It has 32 address registers, the ESP32 has 64, so registers reach the stack sooner. `qemu-user` cannot be used: it stops at 1 GB of addresses.
- Write memory through the gdb stub in pieces of 1 KB or less; larger writes can hang it.
- Use an existing board description where there is one. Model a missing peripheral only as far as the firmware polls it.

## A CPU that neither has, such as the 8051

**A CPU that neither has, such as the 8051**: write a small core in C, with a snapshot function, and call it from Python. A Python core is about a hundred times slower.

- Check it against an independent simulator (`s51` from uCsim for the 8051) on random programs that cover every opcode, and plant one error to see that it is caught. Fill all memory you compare, on both sides. Feed the simulator one whole program per run; stepping it by hand is slow.
- Chip makers give ordinary-looking registers extra behaviour. If far calls return to the wrong bank, look at which register the bank trampolines save to: it may work as a stack.
- The simulator can be wrong too. Where the two disagree, read the processor manual before you change your core. Known in QEMU 8.2: SH4 `addv`, `rotl` and `rotr`; AVR `RAMPZ`, so `ELPM` reads only the first 64 KB.

## A CPU that only Ghidra knows

- If only Ghidra knows the processor, its `EmulatorHelper` can run a whole small firmware. Pass `writeMemory` a copy of your array, because it keeps the one you give it. Check that interrupt returns work, and prove it with standard test vectors like any other core. It is slow, often about one message a second. To fuzz, export the p-code of the functions you need, translate it to C and compile that, which can be a thousand times faster. Compare outcome, instruction count and a digest of memory with Ghidra on some dozens of inputs, and break one operation on purpose to see that the comparison notices. System registers have their own address space, so do not treat them as RAM, and split the generated code into many functions, because one huge `switch` takes minutes to compile.
