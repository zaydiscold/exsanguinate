"""Compare sang eval with the standalone Ghidra build from harness/ghidra_engine.sh."""
import argparse
from itertools import product
from pathlib import Path
from random import Random
import struct
import subprocess
import tempfile

RECORD = struct.Struct("<6Q")
WIDTHS = range(1, 9)


def cases():
    rng = Random(12003)
    for a in (0, 1):
        yield 37, 1, 1, a, 0, 0
        for op, b in product(range(38, 41), (0, 1)):
            yield op, 1, 1, a, b, 0
    for n in WIDTHS:
        bits = n * 8
        sign = 1 << (bits - 1)
        mask = 2 * sign - 1
        edges = (0, 1, 2, sign - 1, sign, sign + 1, mask - 1, mask)
        values = [*edges, *(rng.getrandbits(bits) for _ in range(64))]
        for a in values:
            for op in (1, 24, 25):
                yield op, n, n, a, 0, 0
            for out in WIDTHS:
                for op in (72, 73):
                    yield op, out, n, a, 0, 0
                if out > n:
                    for op in (17, 18):
                        yield op, out, n, a, 0, 0
                    low_mask = (1 << (8 * (out - n))) - 1
                    for low in (0, low_mask, rng.getrandbits(8 * (out - n))):
                        yield 62, out, n, a, low, 0
                elif out < n:
                    for offset in range(n - out + 1):
                        yield 63, out, n, a, offset, 0
            for shift in (0, 1, bits - 1, bits, bits + 1, 64, mask, rng.randrange(bits)):
                for op in (29, 30, 31):
                    yield op, n, n, a, shift, 0
        pairs = list(product(edges, repeat=2))
        pairs.extend((rng.getrandbits(bits), rng.getrandbits(bits)) for _ in range(256))
        for a, b in pairs:
            for op in (*range(11, 17), *range(19, 24), 26, 27, 28, *range(32, 37), 66):
                if n == 8 and op in (34, 36) and a == sign and b == mask:
                    continue  # signed min64 / -1 and min64 % -1 are undefined in C++
                out = 1 if op <= 16 or 21 <= op <= 23 else n
                yield op, out, n, a, b, 0
            for scale in (1, 2, 3, 8, rng.randint(1, mask)):
                yield 65, n, n, a, b, scale


def build(gd, judge):
    objects = sorted(p for p in (gd / "o").glob("*.o")
                     if not p.name.startswith("test") or p.name == "testfunction.cc.o")
    subprocess.run(["clang++", "-std=c++11", "-O2", "-D__TERMINAL__", "-I", gd / "cpp",
                    Path(__file__).with_name("behavior_judge.cc"), *objects, "-lz", "-o", judge],
                   check=True, timeout=120)


def check(sang, gd, work):
    judge = work / "judge"
    build(gd, judge)
    rows = list(cases())
    path = work / "cases.bin"
    path.write_bytes(b"".join(RECORD.pack(*row) for row in rows))
    with path.open("rb") as stream:
        expected = subprocess.check_output([judge], stdin=stream, timeout=60).splitlines()
    actual = subprocess.check_output([sang, "eval", path], timeout=60).splitlines()
    if len(expected) != len(rows) or len(actual) != len(rows):
        raise SystemExit(f"{len(rows)} cases, {len(expected)} Ghidra lines, {len(actual)} sang lines")
    errors = 0
    for i, (row, ref, got) in enumerate(zip(rows, expected, actual)):
        if ref != got:
            if errors < 10:
                print(f"record {i} {row} Ghidra {ref!r} sang {got!r}")
            errors += 1
    print(f"{len(rows)} cases across {len({row[0] for row in rows})} opcodes, "
          f"{expected.count(b'unknown')} divide/remainder by zero, {errors} mismatches")
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang")
    parser.add_argument("gd2", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sang-behavior-") as directory:
        check(args.sang, args.gd2, Path(directory))
