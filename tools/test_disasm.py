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
        report = run(image, "0")
        failed += "not a Linux program" not in report
        print("PASS" if "not a Linux program" in report else "FAIL", "explains a file it cannot read")
    print(f"{failed} failed" if failed else "all passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
