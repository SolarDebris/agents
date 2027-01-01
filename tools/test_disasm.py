#!/usr/bin/env python3
"""Checks disasm.py on small hand-made images, one for each kind of processor.

Names of imported functions need a real Linux program, so they are not tested here.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

DIS = Path(__file__).with_name("disasm.py")
TEXT = b"hello there\0"
# Each image: a function that loads the address of TEXT and calls the function at 0x1020.
IMAGES = {
    "arm": ["00482de9", "00009fe5", "040000eb", "40100000", "0088bde8", "", "", "", "1eff2fe1"],
    "thumb": ["00b50148", "00f00cf8", "40100000", "00bd0000", "", "", "", "", "70470000"],
    "arm64": ["fd7bbfa9", "00000090", "00000191", "05000094", "c0035fd6", "", "", "", "c0035fd6"],
    "mips": ["e0ffbd27", "0000043c", "40108424", "0804000c", "00000000", "", "", "", "0800e003"],
    "mipsbe": ["27bdffe0", "3c040000", "24841040", "0c000408", "00000000", "", "", "", "03e00008"],
}

# Each image: reads the words at 0x1040 and 0x1044, then writes the one at 0x1044.
VARIABLES = {
    "arm": ["0c009fe5", "001090e5", "041090e5", "041080e5", "1eff2fe1", "40100000"],
    "arm64": ["00000090", "014040b9", "014440b9", "014400b9", "c0035fd6"],
    "mips": ["0000043c", "4010828c", "4410828c", "441082ac", "0800e003"],
    "mipsbe": ["3c040000", "8c821040", "8c821044", "ac821044", "03e00008"],
}

# Each image: a call, and straight after it the first of the instructions that load the address of TEXT.
AFTER_CALL = {
    "arm": ["00482de9", "050000eb", "08009fe5", "0000a0e1", "00008fe0", "0088bde8", "28000000", "", "1eff2fe1"],
    "thumb": ["00b500f0", "0df80248", "c0467844", "00bd0000", "32000000", "", "", "", "70470000"],
    "arm64": ["fd7bbfa9", "07000094", "00000090", "00000191", "c0035fd6", "", "", "", "c0035fd6"],
}


def run(*args):
    done = subprocess.run([sys.executable, str(DIS), *map(str, args)], capture_output=True, text=True)
    return done.stdout + done.stderr


def main():
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        for arch, words in IMAGES.items():
            image = Path(tmp) / arch
            code = b"".join(bytes.fromhex(w) if w else bytes(4) for w in words).ljust(0x40, b"\0")
            image.write_bytes(code + TEXT)
            raw = ("--raw", arch, "--base", "0x1000")
            listing = run(image, "0x1000", "5", *raw)
            for name, ok in (
                ("reads the text's address", "'hello there'" in listing),
                ("finds the call", "1 place(s) found" in run(image, "--calls", "0x1020", *raw)),
                ("finds where an address is used", "address used" in run(image, "--calls", "0x1040", *raw)),
                ("stops after COUNT lines", run(image, "--func", "0x1004", "2", *raw).count("\n") == 2),
                ("finds the use of the text", "1 place(s) found" in run(image, "--text", "hello", *raw)),
                ("finds the function", run(image, "--func", "0x1004", *raw).startswith("0x1000 ")),
            ):
                failed += not ok
                print("PASS" if ok else "FAIL", arch, name)
                if not ok:
                    print(listing)
        for arch, words in VARIABLES.items():
            image = Path(tmp) / arch
            image.write_bytes(b"".join(bytes.fromhex(w) for w in words).ljust(0x60, b"\0"))
            report = run(image, "--calls", "0x1044", "--raw", arch, "--base", "0x1000")
            ok = report.count("read: 0x1044") == 1 and report.count("written: 0x1044") == 1 and "2 place(s)" in report
            failed += not ok
            print("PASS" if ok else "FAIL", arch, "finds the read and the write of a variable, not its neighbour")
            if not ok:
                print(report)
        for arch, words in AFTER_CALL.items():
            image = Path(tmp) / arch
            image.write_bytes(b"".join(bytes.fromhex(w) if w else bytes(4) for w in words).ljust(0x40, b"\0") + TEXT)
            report = run(image, "--text", "hello", "--raw", arch, "--base", "0x1000")
            ok = "1 place(s) found" in report
            failed += not ok
            print("PASS" if ok else "FAIL", arch, "finds a text whose address is loaded straight after a call")
            if not ok:
                print(report + run(image, "0x1000", "9", "--raw", arch, "--base", "0x1000"))
        # A handler at 0x1010 that is registered by its odd address, as Thumb code does
        image = Path(tmp) / "handler"
        image.write_bytes(bytes.fromhex("00b50148 00bd0000 11100000 00000000 70470000".replace(" ", "")).ljust(0x40, b"\0"))
        for what in ("0x1010", "0x1011"):
            report = run(image, "--calls", what, "--raw", "thumb", "--base", "0x1000")
            ok = "address used" in report
            failed += not ok
            print("PASS" if ok else "FAIL", "thumb finds a registered handler as", what)
            if not ok:
                print(report)
        report = run(image, "0")
        failed += "not a Linux program" not in report
        print("PASS" if "not a Linux program" in report else "FAIL", "explains a file it cannot read")
    print(f"{failed} failed" if failed else "all passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
