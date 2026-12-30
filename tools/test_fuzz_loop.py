#!/usr/bin/env python3
"""Checks that fuzz_loop.py finds planted bugs and reports broken harnesses. Run: python3 tools/test_fuzz_loop.py"""
import contextlib, io, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fuzz_loop as fl


def case(name, want, make, seeds=(b"LEN=4;abcd",), hit=False, seconds=1.5, **more):
    cov, state, text = set(), [0], io.StringIO()
    with contextlib.redirect_stdout(text):
        found = fl.fuzz(make(cov, state), list(seeds), cov, seconds=seconds, workers=2, **more)
    ok = want in text.getvalue() and bool(found) == hit
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        print(text.getvalue())
    return ok


def value(cov, state):              # a value longer than 40 bytes
    def run(d):
        cov.add(min(len(d), 60) // 4)
        return ("fault", "overflow at 0x100") if d[:4] == b"LEN=" and len(d.split(b";")[-1]) > 40 else ("ok", "")
    return run


def entries(cov, state):            # a list of more than 32 entries, each one a valid number
    def run(d):
        if d[:5] != b'{"v":' or b"]" not in d: return "ok", "bad"
        items = d[5:d.index(b"]")].lstrip(b"[").split(b",")
        cov.add(("n", min(len(items), 40) // 4))
        good = all(i.isdigit() for i in items)
        return ("fault", "33rd entry") if good and len(items) > 32 else ("ok", str(good))
    return run


def clean(cov, state):
    def run(d): cov.add(len(d) // 8); return "ok", ""
    return run


def leak(cov, state):
    def run(d):
        cov.add(len(d) // 8); state[0] |= len(d) > 200
        return "ok", "wrong" if state[0] else "right"
    return run


def once(cov, state):
    def run(d):
        cov.add(len(d) // 8); state[0] += 1
        return ("fault", "only after many cases") if state[0] == 500 else ("ok", "")
    return run


def broken(cov, state):
    def run(d):
        if len(d) > 30: raise KeyError("stub missing")
        return "ok", ""
    return run


def slow(cov, state):
    def run(d): cov.add(len(d) // 8); time.sleep(0.05); return "ok", ""
    return run


def limit(cov, state):
    def run(d): cov.add(len(d) // 8); return ("slow", "step limit") if len(d) > 100 else ("ok", "")
    return run


def flat(cov, state):
    def run(d): cov.add(1); return "ok", ""
    return run


def on_seed(cov, state):
    def run(d): cov.add(len(d) // 8); return ("fault", "x") if d == b"BAD" else ("ok", "")
    return run


SERVER = "import sys\nfor l in sys.stdin: print(int(len(bytes.fromhex(l)) > 60), flush=True)"
helpers = {}


def helper(cov, state):             # the parser runs in another program, one per worker
    def run(d):
        if os.getpid() not in helpers:
            helpers[os.getpid()] = subprocess.Popen([sys.executable, "-c", SERVER, "fuzz-loop-test-helper"], stdin=-1, stdout=-1, text=True)
        h = helpers[os.getpid()]
        h.stdin.write(d.hex() + "\n"); h.stdin.flush(); cov.add(len(d) // 8)
        return ("fault", "long input") if h.stdout.readline() == "1\n" else ("ok", "")
    return run


results = [
    case("finds a planted long value", "repeats in a new process", value, hit=True),
    case("finds a planted long list", "33rd entry", entries, seeds=(b'{"v":[1,2,3],"name":"abc"}',), hit=True, seconds=4),
    case("no bug: says that this alone proves nothing", "counts only with a planted bug", clean),
    case("reports state that leaks between cases", "state leaks", leak),
    case("rejects a stop that does not repeat", "DOES NOT REPEAT", once),
    case("reports a harness error, not a finding", "harness error in worker", broken),
    case("reports a slow harness", "under 100 executions", slow),
    case("keeps slow inputs apart from faults", "not faults: step limit", limit),
    case("reports missing coverage growth", "coverage did not grow", flat),
    case("says when a seed is the bug", "A SEED, not found", on_seed, seeds=(b"BAD", b"good"), hit=True),
    case("works with one outside program per worker", "repeats in a new process", helper, hit=True),
]
time.sleep(0.5)
left = subprocess.run(["pgrep", "-f", "fuzz-loop-test-helpe[r]"], capture_output=True, text=True).stdout.split()
print("PASS outside programs end with their workers" if not left else "FAIL still running: %s" % left)
results.append(not left)
sys.exit(not all(results))
