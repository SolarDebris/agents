#!/usr/bin/env python3
"""Read machine code from a Linux program or a raw image, with names filled in.

    disasm.py FILE ADDR [COUNT]        COUNT instructions from ADDR (default 40)
    disasm.py FILE --func ADDR [COUNT] the whole function that contains ADDR
    disasm.py FILE --calls WHAT        every call of a function, and every place that uses its
                                       address, such as a table or a "register handler" call.
                                       For a variable: every read and write with a known address
    disasm.py FILE --text WORDS        strings that contain WORDS, and where they are used
    disasm.py FILE --data ADDR [COUNT] COUNT words of data, with what each one points to
    disasm.py FILE --imports           names of all imported functions

For a raw image add:  --raw ARCH --base ADDR
ARCH is arm, thumb, arm64, mips (little-endian) or mipsbe. An odd ADDR means Thumb.
ADDR and WHAT can also be the name of a function. --short leaves out lines that say little.

Names come from the import table, strings from the data. Calls through a pointer
that is only known at run time are shown without a name and are not found by --calls.
So "0 place(s) found" does not prove that nothing uses an address.
The start of a function is a guess: the last place that saves the return address.
Needs capstone and pyelftools (pip install capstone pyelftools).
"""
import argparse
import bisect
import re
import struct
import sys

import capstone as cs

ARCHS = {
    "arm": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM, "<"),
    "thumb": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB, "<"),
    "arm64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM, "<"),
    "mips": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | cs.CS_MODE_LITTLE_ENDIAN, "<"),
    "mipsbe": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | cs.CS_MODE_BIG_ENDIAN, ">"),
}
MASK = 0xFFFFFFFF


class Program:
    def __init__(self, path, raw=None, base=0):
        self.data = open(path, "rb").read()
        self.names, self.got, self.segments, self.code = {}, {}, [], []
        self.imports, self.gp = set(), None
        self.jumps, self.dyn, self.sections = {}, [], {}
        self.mips16 = False
        if not raw and self.data[:4] != b"\x7fELF":
            sys.exit(f"{path} is not a Linux program. For a raw image add --raw ARCH --base ADDR")
        if raw:
            self.arch = raw
            self.segments = [(base, 0, len(self.data))]
            self.code = [(base, base + len(self.data))]
        else:
            self.load_elf(path)
        self.order = ARCHS[self.arch][2]
        if not raw:
            self.load_stubs()

    def load_elf(self, path):
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(open(path, "rb"))
        machine = elf["e_machine"]
        self.arch = {"EM_ARM": "arm", "EM_AARCH64": "arm64", "EM_MIPS": "mips" if elf.little_endian else "mipsbe"}.get(machine)
        if not self.arch:
            sys.exit(f"{machine} is not supported here. Use Ghidra or objdump")
        for s in elf.iter_segments():
            if s["p_type"] == "PT_LOAD":
                self.segments.append((s["p_vaddr"], s["p_offset"], s["p_filesz"]))
                if s["p_flags"] & 1:
                    self.code.append((s["p_vaddr"], s["p_vaddr"] + s["p_filesz"]))
        self.sections = {s.name: (s["sh_addr"], s["sh_size"]) for s in elf.iter_sections() if s["sh_addr"]}
        if ".text" in self.sections:
            a, n = self.sections[".text"]
            self.code = [(a, a + n)]
        dynamic = next((s for s in elf.iter_segments() if s["p_type"] == "PT_DYNAMIC"), None)
        if dynamic:
            tags = {t.entry.d_tag: t.entry.d_val for t in dynamic.iter_tags()}
            self.dyn = list(dynamic.iter_symbols())
            section = elf.get_section_by_name(".dynsym")
            if section and section.num_symbols() > len(self.dyn):
                self.dyn = list(section.iter_symbols())  # the hash table can leave out imported names
            for table in dynamic.get_relocation_tables().values():
                for r in table.iter_relocations():
                    if 0 < r["r_info_sym"] < len(self.dyn) and self.dyn[r["r_info_sym"]].name:
                        self.jumps[r["r_offset"]] = self.dyn[r["r_info_sym"]].name
            if machine == "EM_MIPS" and "DT_PLTGOT" in tags:
                got, first = tags["DT_PLTGOT"], tags.get("DT_MIPS_GOTSYM", 0)
                self.gp = got + 0x7FF0
                for i, sym in enumerate(self.dyn[first:]):
                    self.got[got + 4 * (tags["DT_MIPS_LOCAL_GOTNO"] + i)] = sym.name
        self.mips16 = machine == "EM_MIPS" and bool(elf["e_flags"] & 0x04000000)
        symbols = list(self.dyn)
        table = elf.get_section_by_name(".symtab")
        symbols += list(table.iter_symbols()) if table else []
        for sym in symbols:
            if sym.name and not sym.name.startswith("$"):
                if sym["st_shndx"] == "SHN_UNDEF":
                    self.imports.add(sym.name)
                elif sym["st_info"]["type"] == "STT_FUNC":
                    self.names[sym["st_value"] & ~1 if self.arch == "arm" else sym["st_value"]] = sym.name
                if sym["st_shndx"] == "SHN_UNDEF" and sym["st_value"]:
                    self.names[sym["st_value"]] = sym.name

    def load_stubs(self):
        """Name the small jump stubs in .plt by the table entry that each one loads."""
        places = [self.sections[s] for s in (".plt", ".plt.sec", ".iplt") if s in self.sections]
        if not places and self.jumps:
            places = self.find_stubs()
        for start, size in places:
            regs, first = {}, start
            for ins in self.sweep(start, start + size):
                ops, m = ins.op_str, ins.mnemonic
                if self.arch == "arm":
                    n = [int(x, 0) for x in re.findall(r"#(-?\w+)", ops)]
                    if m in ("add", "adr") and re.match(r"(ip|r12), (pc|#)", ops):
                        value = n[0] if len(n) < 2 else ((n[0] >> n[1]) | (n[0] << (32 - n[1]))) & MASK
                        first, regs["ip"] = ins.address, (ins.address & ~3) + 8 + value
                    elif m == "add" and re.match(r"(ip|r12), (ip|r12), #", ops) and "ip" in regs:
                        regs["ip"] += n[0] if len(n) < 2 else ((n[0] >> n[1]) | (n[0] << (32 - n[1]))) & MASK
                    elif m == "ldr" and ops.startswith("pc, [") and "ip" in regs:
                        self.name_stub(first, (regs.pop("ip") + (n[0] if n else 0)) & MASK)
                else:
                    if m in ("adrp", "lui"):
                        first = ins.address
                    self.track(ins, regs)
                    m2 = re.match(r"(\w+|\$\w+), \[(\w+)(?:, #(\w+))?\]", ops) if self.arch == "arm64" and m == "ldr" else None
                    if m2 and m2[2] in regs:
                        self.name_stub(first, regs[m2[2]] + int(m2[3] or "0", 0))
                    m3 = re.match(r"(\$\w+), (-?\w+)\((\$\w+)\)", ops) if m == "lw" else None
                    if m3 and "at:" + m3[1] in regs:
                        self.name_stub(first, regs["at:" + m3[1]])

    def find_stubs(self):
        """For programs without a section table: the stubs all look alike and stand together."""
        looks = {
            "arm": rb".[\xc0-\xcf]\x8f\xe2..\x8c\xe2.[\xf0-\xff]\xbc\xe5",
            "arm64": rb"...[\x90\xb0\xd0\xf0]...\xf9....\x20\x02\x1f\xd6",
            "mips": rb"..\x0f\x3c..\xf9\x8d",
            "mipsbe": rb"\x3c\x0f..\x8d\xf9..",
        }
        places = []
        for start, end in self.code:
            found = [m.start() for m in re.finditer(looks[self.arch], self.read(start, end - start), re.S)]
            if found:
                places.append((start + found[0], found[-1] - found[0] + 16))
        return places

    def is_thumb(self):
        """Read the code both ways. The right one calls far more known functions."""
        known = {a for a in self.names if self.names[a] in self.imports}
        hits = [0, 0]
        for mode in (0, 1):
            for start, end in self.code:
                for ins in self.sweep(start, min(end, start + 0x80000), bool(mode)):
                    if ins.mnemonic in ("bl", "blx") and ins.op_str.startswith("#") and int(ins.op_str[1:], 0) in known:
                        hits[mode] += 1
        return hits[1] > hits[0]

    def name_stub(self, stub, slot):
        if slot in self.jumps:
            self.names[stub] = self.jumps[slot]
            before = self.read(stub - 4, 4)
            if self.arch == "arm" and before and before[:2] == b"\x78\x47":
                self.names[stub - 4] = self.jumps[slot]

    def read(self, addr, size):
        for start, offset, length in self.segments:
            if start <= addr < start + length:
                return self.data[offset + addr - start:offset + min(addr - start + size, length)]
        return b""

    def word(self, addr):
        raw = self.read(addr, 4)
        return struct.unpack(self.order + "I", raw)[0] if len(raw) == 4 else None

    def string(self, addr):
        raw = self.read(addr, 120).split(b"\0")[0]
        if len(raw) >= 3 and all(32 <= c < 127 or c in (9, 10, 13) for c in raw):
            return raw.decode()
        return None

    def sweep(self, start, end, thumb=False):
        arch, mode, _ = ARCHS["thumb" if thumb and self.arch == "arm" else self.arch]
        md = cs.Cs(arch, mode)
        step = 2 if self.arch == "thumb" or thumb else 4
        at = start
        while at < end:
            block = self.read(at, end - at)
            if not block:
                return
            for ins in md.disasm(block, at):
                yield ins
                at = ins.address + ins.size
            if at < end:
                at += step

    def describe(self, value):
        if value is None:
            return ""
        if value in self.names:
            return self.names[value]
        if value in self.got:
            return self.got[value]
        text = self.string(value)
        return repr(text) if text else f"{value:#x}"

    def track(self, ins, regs):
        """Follow constants through registers. Returns a note about this instruction, or ''."""
        m, ops = ins.mnemonic, [o.strip() for o in re.split(r",\s*(?![^\[]*\])", ins.op_str)]
        num = lambda t: int(t.lstrip("#"), 0)
        dest, value, note = ops[0] if ops else "", None, ""
        if self.arch.startswith("mips"):
            gp = "$gp"
            if m in ("jal", "bal", "j") and re.fullmatch(r"0x\w+", dest):
                return "call:" + str(num(dest))
            if m == "jalr" or (m == "jr" and dest == "$t9"):
                name = regs.get("name:" + ops[-1])
                return "call:" + (name if name else str(regs[ops[-1]]) if ops[-1] in regs else "")
            if m == "lui":
                value = num(ops[1]) << 16 & MASK
            elif m in ("addiu", "ori") and len(ops) == 3 and (ops[1] in regs or (ops[1] == gp and self.gp)):
                base = regs.get(ops[1], self.gp)
                value = (base + num(ops[2])) & MASK if m == "addiu" else base | num(ops[2])
            elif m in ("move", "addu", "or") and ops[1] in regs and ops[-1] in ("$zero", ops[1]):
                value = regs[ops[1]]
                if "name:" + ops[1] in regs:
                    regs["name:" + dest] = regs["name:" + ops[1]]
            mem = re.fullmatch(r"(-?\w+)?\((\$\w+)\)", ops[-1]) if ops else None
            if mem and m == "lw":
                base = self.gp if mem[2] == gp else regs.get(mem[2])
                regs.pop("name:" + dest, None)
                regs.pop("at:" + dest, None)
                if base is not None:
                    slot = (base + int(mem[1] or "0", 0)) & MASK
                    regs["at:" + dest] = slot
                    if mem[2] == gp:
                        value = self.word(slot)
                        if slot in self.got:
                            regs["name:" + dest] = self.got[slot]
                            regs.pop(dest, None)
                            return self.got[slot]
            if m[0] in "sb" and m not in ("sll", "slt", "slti", "sltu", "sltiu", "sra", "srl", "subu", "sub", "bal"):
                return ""
        else:
            target = re.fullmatch(r"#?(0x\w+)", dest)
            if m in ("bl", "blx", "b", "b.w") and target:
                here = num(target[1])
                return "call:" + str(here) if m.startswith("bl") or here in self.names else ""
            pc = (ins.address & ~3 if ins.size == 2 or self.arch == "thumb" else ins.address) + (4 if ins.size == 2 or self.arch == "thumb" else 8)
            literal = re.fullmatch(r"\[pc(?:, #(-?\w+))?\]", ops[1]) if m in ("ldr", "ldr.w") and len(ops) > 1 else None
            if literal:
                value = self.word(pc + int(literal[1] or "0", 0))
                if value in self.jumps:
                    note = self.jumps[value]
            elif m in ("adr", "adr.w") and ops[1].startswith("#"):
                value = num(ops[1]) if self.arch == "arm64" else pc + num(ops[1])
            elif m == "adrp":
                value = num(ops[1])
            elif m in ("movw", "mov", "mov.w") and len(ops) > 1 and ops[1].startswith("#"):
                value = num(ops[1])
                if m != "movw":
                    regs[dest] = value & MASK
                    return ""
                note = " "
            elif m == "movt" and dest in regs:
                value = regs[dest] & 0xFFFF | num(ops[1]) << 16
            elif m == "add" and len(ops) == 3 and ops[1] == "pc" and ops[2] in regs:
                value = (pc + regs[ops[2]]) & MASK
            elif m == "add" and len(ops) == 3 and ops[2] == "pc" and ops[1] in regs:
                value = (pc + regs[ops[1]]) & MASK
            elif m == "add" and len(ops) == 3 and ops[1] in regs and ops[2] in regs:
                value = (regs[ops[1]] + regs[ops[2]]) & MASK
            elif m.startswith("ldr") and len(ops) == 2 and re.fullmatch(r"\[(\w+), (\w+)\]", ops[1]):
                pair = re.findall(r"\w+", ops[1])
                if pair[0] in regs and pair[1] in regs:
                    slot = (regs[pair[0]] + regs[pair[1]]) & MASK
                    value, note = self.word(slot), self.jumps.get(slot, "")
            elif m == "add" and len(ops) == 2 and ops[1] == "pc" and dest in regs:
                value = (ins.address + 4 + regs[dest]) & MASK  # not rounded down, unlike a load
            elif m in ("add", "adds") and len(ops) == 3 and ops[1] in regs and ops[2].startswith("#") and "lsl" not in ins.op_str:
                value = regs[ops[1]] + num(ops[2])
                stepping = dest == ops[1] and self.string(value - 1)  # a pointer that walks through a text
                if stepping or not self.string(value) and value not in self.names:
                    note = " "
            elif m in ("mov", "movs") and len(ops) == 2 and ops[1] in regs:
                value = regs[ops[1]]
                note = " "
            if re.match(r"(str|cmp|cmn|tst|teq|push|stm|b|cb)", m) and not m.startswith("bic"):
                return ""
        if value is None:
            for key in (dest, "name:" + dest):
                regs.pop(key, None)
            return ""
        regs[dest] = value
        if note:
            return note.strip()
        return "" if m == "lui" or m == "adrp" else self.describe(value)

    def touches(self, ins, regs):
        """The address in memory that a load or store uses, if its base register is known."""
        if not re.match(r"(l[bhwd]|s[bhwd]|ldr|str)", ins.mnemonic):
            return None
        m = re.search(r"(-?\w+)?\((\$\w+)\)$", ins.op_str) or re.search(r"\[(\w+)(?:, #(-?\w+))?\]$", ins.op_str)
        if not m:
            return None
        reg, offset = (m[2], m[1]) if m[2] and m[2].startswith("$") else (m[1], m[2])
        base = self.gp if reg == "$gp" else regs.get(reg)
        return None if base is None else (base + int(offset or "0", 0)) & MASK

    def walk(self, start, end, thumb=False):
        """Yields (instruction, note, call target or name). self.loaded is the constant just put in a register,
        self.touched the known address that a load or store uses."""
        regs, forget = {}, False
        def after_call():
            keep = {k: v for k, v in regs.items() if re.search(r"(\$s\d|\$fp|\br[4-9]|\br1[01]|\bs[bl]|\bfp|\bx(19|2\d))$", k)}
            regs.clear()
            regs.update(keep)

        delay = self.arch.startswith("mips")  # there, the instruction after a call runs before it
        for ins in self.sweep(start, end, thumb):
            if forget and not delay:
                after_call()
                forget = False
            self.touched = self.touches(ins, regs)
            note = self.track(ins, regs)
            first = ins.op_str.split(",")[0]
            self.loaded = regs.get(first) if note and not note.startswith("call:") else None
            self.loaded_name = regs.get("name:" + first)
            if forget:
                after_call()
                forget = False
            if note.startswith("call:"):
                what = note[5:]
                name = self.names.get(int(what), "") if what.isdigit() else what
                yield ins, name, (int(what) if what.isdigit() else what)
                forget = True
            else:
                if re.match(r"(jr|bx)$", ins.mnemonic) or (ins.mnemonic in ("pop", "ldm", "pop.w") and "pc" in ins.op_str) or ins.mnemonic == "ret":
                    forget = True
                yield ins, note, None

    def find(self, what):
        """An address, or the name of a function, as an address. None if the name is only imported."""
        try:
            return int(what, 0)
        except ValueError:
            pass
        for addr, name in self.names.items():
            if name == what and name not in self.imports:
                return addr
        if what in self.imports:
            return next((a for a, n in self.names.items() if n == what), None)
        sys.exit(f"no function called {what!r} in this program. See --imports")

    def pointers(self, value):
        """Places in the data that hold this address."""
        want = {struct.pack(self.order + "I", v) for v in {value, value | (self.arch in ("arm", "thumb") and not self.string(value))}}
        a, n = self.sections.get(".dynsym", (0, 0))
        skip = lambda at: at in self.got or a <= at < a + n
        for start, offset, length in self.segments:
            block = self.data[offset:offset + length]
            for w in want:
                at = block.find(w)
                while at >= 0:
                    if (start + at) % 4 == 0 and not skip(start + at):
                        yield start + at
                    at = block.find(w, at + 1)

    def starts(self, thumb=False):
        """Guessed starts of functions."""
        sure = set(a for a in self.names if any(s <= a < e for s, e in self.code))
        found = set()
        for start, end in self.code:
            previous = None
            for ins in self.sweep(start, end, thumb):
                m, ops = ins.mnemonic, ins.op_str
                if self.arch.startswith("mips"):
                    if m == "addiu" and ops.startswith("$sp, $sp, -"):
                        first = previous if previous and previous.mnemonic == "addu" and "$gp" in previous.op_str else ins
                        found.add(first.address - 8 if first is previous else ins.address)
                elif (m.startswith("push") and "lr" in ops) or (m.startswith("stm") and "sp!" in ops and "lr" in ops) or (m in ("str", "str.w") and re.match(r"lr, \[sp, #-\w+\]!", ops)) or (m == "stp" and ops.startswith("x29, x30, [sp") and ops.endswith("!")):
                    old = previous and previous.mnemonic == "mov" and previous.op_str in ("ip, sp", "r12, sp")
                    found.add(previous.address if old else ins.address)
                if m in ("jal", "bl", "blx") and re.fullmatch(r"#?0x\w+", ops):
                    sure.add(int(ops.lstrip("#"), 0))
                previous = ins
        # Many functions do a little work before they save the return address
        known = sorted(sure)
        for a in list(found):
            i = bisect.bisect_right(known, a)
            if i and a - known[i - 1] <= 16:
                found.discard(a)
        return sorted(a for a in found | sure if any(s <= a < e for s, e in self.code))


def show(ins, note, target, short=False):
    if short and (ins.mnemonic == "nop" or re.match(r"\$gp, .*\(\$sp\)$", ins.op_str)):
        return
    where = f"{target:#x} " if isinstance(target, int) else ""
    tail = f"   ; {where if note else ''}{note}" if note else ""
    print(f"{ins.address:#x}  {ins.bytes.hex():<10} {ins.mnemonic} {ins.op_str}{tail}".rstrip())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("addr", nargs="?")
    ap.add_argument("count", nargs="?", type=int)
    ap.add_argument("--func")
    ap.add_argument("--calls")
    ap.add_argument("--text")
    ap.add_argument("--data")
    ap.add_argument("--imports", action="store_true")
    ap.add_argument("--short", action="store_true", help="leave out nop and the reloading of $gp")
    ap.add_argument("--raw", choices=ARCHS)
    ap.add_argument("--base", type=lambda t: int(t, 0), default=0)
    ap.add_argument("--thumb", action="store_true", help="read a Linux ARM program as Thumb. Usually noticed without this")
    args = ap.parse_args()
    prog = Program(args.file, args.raw, args.base)
    thumb = args.thumb or (prog.arch == "arm" and not args.raw and prog.is_thumb())

    if prog.mips16:
        print("Warning: this program has MIPS16 code, which this tool reads wrongly and in which it finds no calls. "
              "Use Ghidra (tools/ghidra.sh)", file=sys.stderr)
    if args.imports:
        print("\n".join(sorted(prog.imports)))
        return 0
    if args.data:
        start = prog.find(args.data)
        for at in range(start, start + 4 * int(args.addr or "16", 0), 4):
            value = prog.word(at)
            if value is None:
                break
            what = prog.describe(value)
            print(f"{at:#x}  {value:08x}" + (f"   ; {what}" if what != f"{value:#x}" else ""))
        return 0
    if args.func:
        args.count, args.func = int(args.addr, 0) if args.addr else None, prog.find(args.func)
        args.addr = None
    if args.addr is not None:
        args.addr, args.count = prog.find(args.addr), args.count or 40
        text = prog.string(args.addr)
        if text and not any(s <= args.addr < e for s, e in prog.code):
            print(f"{args.addr:#x} is data, not code: {text!r}")
            return 0
        thumb = thumb or (prog.arch == "arm" and args.addr & 1)
        for i, row in enumerate(prog.walk(args.addr & ~1, args.addr + 4 * args.count + 8, thumb)):
            if i == args.count:
                break
            show(*row, args.short)
        return 0
    if args.func is not None:
        thumb = thumb or (prog.arch == "arm" and args.func & 1)
        starts = prog.starts(thumb)
        at = bisect.bisect_right(starts, args.func & ~1)
        if not at:
            sys.exit("no function found around that address")
        end = starts[at] if at < len(starts) else next(e for s, e in prog.code if s <= args.func < e)
        for i, row in enumerate(prog.walk(starts[at - 1], end, thumb)):
            if i == args.count:
                break
            show(*row, args.short)
        return 0
    if not args.calls and not args.text:
        ap.error("give an address, --func, --calls, --text, --data or --imports")

    wanted = name = None
    if args.calls:
        wanted = place = prog.find(args.calls)
        if wanted is not None and prog.arch in ("arm", "thumb"):
            wanted &= ~1
        name = args.calls if not args.calls[0].isdigit() else prog.names.get(wanted)
    texts = {}
    if args.text:
        for start, offset, length in prog.segments:
            for m in re.finditer(rb"[\t\n\r\x20-\x7e]{3,}", prog.data[offset:offset + length]):
                if args.text.encode() in m[0]:
                    texts[start + m.start()] = m[0].decode()
        for addr, text in list(texts.items())[:40]:
            print(f"string {addr:#x} {text[:100]!r}")
        if not texts:
            sys.exit("no such string. WORDS is plain text, not a pattern")
    starts, found = prog.starts(thumb), 0
    for start, end in prog.code:
        regs_note = None
        for ins, note, target in prog.walk(start, end, thumb):
            hit, how = False, "call"
            if args.calls:
                if target is None and wanted is not None and re.fullmatch(rf"b(\.w)? #{wanted:#x}", f"{ins.mnemonic} {ins.op_str}"):
                    hit, how, note = True, "jump", f"{wanted:#x}"
                elif target is not None:
                    hit = (wanted is not None and target == wanted) or (name is not None and name in (note, target))
                elif ins.op_str.startswith("$t9"):
                    pass  # the call itself follows
                elif wanted is not None and prog.loaded is not None and prog.loaded in (wanted, wanted | (prog.arch in ("arm", "thumb"))):
                    hit, how = True, "address used"
                elif name and prog.loaded_name == name:
                    hit, how = True, "address used"
                elif place is not None and prog.touched == place:
                    hit, how, note = True, "written" if ins.mnemonic[0] == "s" else "read", f"{place:#x}"
            if args.text and note[:1] in "'\"" and note:
                hit = any(repr(t[k:]).startswith(note[:60].rstrip(note[-1])) and len(note) > 3 for t in texts.values() for k in (0,))
            if hit:
                at = bisect.bisect_right(starts, ins.address)
                inside = f"{starts[at - 1]:#x}" if at else "?"
                found += 1
                what = note or (hex(target) if isinstance(target, int) else target)
                print(f"{ins.address:#x} in function {inside}: {ins.mnemonic} {ins.op_str}   ; {'' if args.text or how == 'call' else how + ': '}{what}"[:200])
    for start in texts:
        for at in prog.pointers(start):
            if found and any(s <= at < e for s, e in prog.code):
                continue  # the constant that one of the lines above loads
            found += 1
            print(f"{at:#x} holds the address of the string at {start:#x} (a table, or a constant in the code)")
    if args.calls and wanted is not None and wanted > 0xFFF:
        for at in prog.pointers(wanted):
            if found and any(s <= at < e for s, e in prog.code):
                continue
            found += 1
            print(f"{at:#x} holds this address (a table, or a constant in the code)")
    print(f"{found} place(s) found")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.stderr.close()
