#!/usr/bin/env python3
"""Coverage-guided mutation loop for emulated parsers.

You write run(data) for your harness. This file does the rest: mutation, several
workers, coverage, checks that no state leaks between cases, and a second run of
every stop in a new process.

    sys.path.insert(0, "tools")
    import fuzz_loop as fl
    cov = fl.cover(uc, 0x10000, 0x40000)      # Unicorn only; any set of ints or tuples works

    def run(data):                            # must reset memory and registers itself
        ...
        return "ok", "parsed"                 # or ("fault", "write past buffer at 0x1234")
                                              # or ("slow", "step limit"), which is not a fault

    fl.fuzz(run, seeds, cov, seconds=40, out="emulation/crashes")

Return a detail that names the cause (an address, not the input), because stops are
grouped by it. If one address has two triggers, such as too short and too long, name them. Let harness errors raise; do not return them as faults.
fix= takes a function that repairs lengths or checksums after mutation.
tokens= takes byte strings that the parser compares with, such as key names.

If run() talks to another program (Ghidra, gdb, QEMU), each worker and each second run
needs its own copy of it: start it on the first call in a process, keep it under
os.getpid(), and make it exit when its input closes. Never start it before fuzz().
start= is the time in seconds that such a program may take before its first answer.
"""
import hashlib, multiprocessing, os, random, sys, time, traceback

INTS = (0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
RUNS = (1, 2, 4, 8, 16, 32, 64, 128, 256, 512)
SPLIT, OPEN = b",;&|\n \0", b"[{(=:?\""
WORD = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-."


def cstr(uc, addr, limit=0x4000):
    """Read a C string in blocks. One byte per mem_read is the usual reason for a slow harness."""
    out = b""
    while len(out) < limit:
        at = addr + len(out)
        part = bytes(uc.mem_read(at, min(256 - (at & 255), limit - len(out))))
        end = part.find(0)
        if end >= 0:
            return out + part[:end]
        out += part
    return out


def cover(uc, low, high, seen=None):
    """Collect new edges between low and high. Python is called once per new edge, not per block.

    If you build a new machine after a fault, pass the old set as seen=, so that both share it.
    """
    from unicorn import UC_HOOK_EDGE_GENERATED
    seen = set() if seen is None else seen
    uc.hook_add(UC_HOOK_EDGE_GENERATED,
                lambda _uc, cur, prev, _data: seen.add((prev.pc, cur.pc)) if low <= cur.pc < high else None)
    return seen


def _words(data):
    """Start and end of each run of text, so that values can grow as a whole."""
    spans, start = [], None
    for i, c in enumerate(data):
        if c in WORD:
            start = i if start is None else start
        elif start is not None:
            spans.append((start, i)); start = None
    if start is not None:
        spans.append((start, len(data)))
    return spans


def _items(data):
    """Start and end of each list item with its separator, so that lists can grow by whole items."""
    spans, start = [], 0
    for i, c in enumerate(data):
        if c in SPLIT:
            spans.append((start, i + 1)); start = i + 1
        elif c in OPEN:
            start = i + 1
    return spans


def mutate(rng, data, corpus, tokens, limit):
    x = bytearray(data)
    for _ in range(rng.choice((1, 1, 1, 2, 3, 5))):
        op, n = rng.randrange(11), len(x)
        at = rng.randrange(n + 1)
        spans = _words(x) if op <= 2 else _items(x) if op == 10 else ()
        if spans and op <= 1:                       # lengthen a value
            a, b = rng.choice(spans)
            fill = x[a:b] if op else bytes([rng.choice((x[b - 1], 0x41, rng.randrange(256)))])
            x[b:b] = (bytes(fill) * rng.choice(RUNS))[:limit]
        elif spans and op == 10:                    # repeat a list item
            a, b = rng.choice(spans)
            x[b:b] = (bytes(x[a:b]) * rng.choice(RUNS))[:limit]
        elif spans:                                 # replace a value
            a, b = rng.choice(spans)
            x[a:b] = rng.choice((b"", b"0", b"-1", b"1", b"65535", b"99999999999", b"%s%n", *tokens))
        elif op == 3 and n:                         # a byte, near its old value or random
            i = rng.randrange(n); x[i] = rng.choice((rng.randrange(256), (x[i] + rng.choice((-1, 1))) & 255, x[i] ^ 1 << rng.randrange(8)))
        elif op == 4 and n:                         # an integer field, both byte orders
            size = rng.choice((1, 2, 4)); i = rng.randrange(n)
            x[i:i + size] = (rng.choice((*INTS, n)) & (1 << 8 * size) - 1).to_bytes(size, rng.choice(("little", "big")))
        elif op == 5 and n:                         # cut a piece out
            i = rng.randrange(n); del x[i:i + rng.choice((1, 2, 4, 8, 32, n))]
        elif op == 6 and n:                         # repeat a piece
            i = rng.randrange(n); j = min(n, i + rng.choice((1, 2, 4, 8, 16, 64))); x[j:j] = bytes(x[i:j]) * rng.choice(RUNS[:7])
        elif op == 7 and corpus:                    # join with another input
            other = rng.choice(corpus); x[at:] = other[rng.randrange(len(other) + 1):]
        elif op == 8 and tokens:
            x[at:at] = rng.choice(tokens)
        else:
            x[at:at] = bytes([rng.randrange(256)]) * rng.choice(RUNS)
        del x[limit:]
    return bytes(x)


def _worker(number, run, seeds, cov, seconds, seed, tokens, fix, limit, pipe):
    try:
        rng = random.Random(seed * 1000 + number)
        first = {s: run(s) for s in seeds}
        at_seeds, corpus, stops, leaks = len(cov), [s for s in seeds if first[s][0] == "ok"], {}, []
        for s, (kind, why) in first.items():
            if kind != "ok":
                stops.setdefault((kind, why), (0, 0.0, s))
        begin = check = time.time(); n = 0
        while corpus and time.time() - begin < seconds:
            before, data = len(cov), mutate(rng, rng.choice(corpus[:len(seeds)] if rng.random() < 0.25 else corpus), corpus, tokens, limit)
            data = fix(data) if fix else data
            kind, why = run(data); n += 1
            if kind != "ok":
                stops.setdefault((kind, why), (n, time.time() - begin, data))
            elif len(cov) > before:
                corpus.append(data)
            if kind != "ok" or time.time() - check > 1:   # a good seed must still give the same answer
                check = time.time(); good = corpus[0]
                if run(good) != first[good] and len(leaks) < 3:
                    leaks.append((n, data))
        pipe.send((number, n, time.time() - begin, at_seeds, len(cov), set(cov), len(corpus), stops, leaks, None))
    except BaseException:
        pipe.send((number, 0, 0.0, 0, 0, set(), 0, {}, [], traceback.format_exc()))


def _again(run, data, pipe):
    try:
        pipe.send(run(data))
    except BaseException as error:
        pipe.send(("harness error", repr(error)))


def _spawn(target, args, wait):
    here, there = multiprocessing.get_context("fork").Pipe(False)
    process = multiprocessing.get_context("fork").Process(target=target, args=(*args, there), daemon=True)
    process.start(); there.close()
    return process, here, time.time() + wait


def _collect(job):
    process, here, until = job
    try:
        return here.recv() if here.poll(max(0, until - time.time())) else None
    except EOFError:
        return None
    finally:
        process.kill(); process.join()


def fuzz(run, seeds, cov, seconds=40, workers=None, seed=1, tokens=(), fix=None, limit=4096, out=None, start=30):
    """Run the loop, print a report, and return {(kind, detail): input} for faults that repeat.

    Call it before run() has been used: each worker and each second run starts from the
    state the harness has at this moment.
    """
    workers = workers or max(1, min(3, (os.cpu_count() or 2) - 1))
    seeds = [fix(s) if fix else s for s in seeds]
    jobs = [_spawn(_worker, (i, run, seeds, cov, seconds, seed, tokens, fix, limit), seconds + start + 30) for i in range(workers)]
    results = [_collect(j) for j in jobs]
    good = [r for r in results if r and not r[9]]
    for r in results:
        if r is None:
            print("PROBLEM: a worker died or hung. Its executions are not counted")
        elif r[9]:
            print("PROBLEM: harness error in worker %d\n%s" % (r[0], r[9]))
    if not good:
        return {}
    total, rate = sum(r[1] for r in good), sum(r[1] / r[2] for r in good if r[2])
    every = set().union(*(r[5] for r in good))
    print("%d workers, %.0f s, %d executions (%.0f/s), coverage %d after seeds, %d at the end, corpus %d"
          % (len(good), max(r[2] for r in good), total, rate, good[0][3], len(every), sum(r[6] for r in good)))
    problems = []
    if rate / len(good) < 100:
        problems.append("under 100 executions per second and worker: profile run() with cProfile before a longer run")
    if len(every) <= good[0][3]:
        problems.append("coverage did not grow")
    if any(r[8] for r in good):
        problems.append("state leaks between cases: a good seed changed its answer. Do not trust this run")
    stops = {}
    for r in good:
        for key, hit in r[7].items():
            if key not in stops or hit[0] < stops[key][0]:
                stops[key] = hit
    found = {}
    slow = [key for key in stops if key[0] == "slow"]
    if slow:
        print("%d kinds of slow input, not faults: %s. Try one with a higher limit: it may be an endless loop"
              % (len(slow), "; ".join(sorted(why for _, why in slow))[:300]))
    for (kind, why), (n, when, data) in sorted(stops.items(), key=lambda item: item[1][0]):
        if kind == "slow":
            continue
        second = _collect(_spawn(_again, (run, data), start + 30))
        same = second == (kind, why)
        origin = "A SEED, not found by the fuzzer" if n == 0 else "execution %d, %.1f s" % (n, when)
        print("%-5s %s | %s | %d bytes | %s" % (kind, why, origin, len(data),
              "repeats in a new process" if same else "DOES NOT REPEAT, so not a finding: %r" % (second,)))
        if same:
            found[(kind, why)] = data
            if out:
                os.makedirs(out, exist_ok=True)
                with open(os.path.join(out, "%s-%s.bin" % (kind, hashlib.sha256(data).hexdigest()[:12])), "wb") as f:
                    f.write(data)
    for text in problems:
        print("PROBLEM: " + text)
    if not found:
        print("no repeatable stop. This counts only with a planted bug that the same settings find")
    sys.stdout.flush()
    return found
