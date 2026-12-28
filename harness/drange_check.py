"""Compare Bloodwork's scalar decompiler package to the Ghidra oracle."""
import argparse
from itertools import zip_longest
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
GHIDRA = Path("/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/cpp")
OBJECTS = ROOT / "build/oracle/obj"


def build(package, source, dependencies=()):
    oracle = ROOT / "build" / f"{package}-oracle"
    blood = ROOT / "build" / f"{package}-blood"
    packages = ROOT / "source/pkg"
    blood_sources = [
        p for name in (package, *dependencies) for p in (packages / name).rglob("*.blood")
    ]
    objects = sorted(p for p in OBJECTS.glob("*.o") if p.name != "consolemain.o")
    if not objects:
        raise SystemExit(f"Build the Ghidra oracle first. No objects in {OBJECTS}")
    if not oracle.exists() or max(p.stat().st_mtime for p in [source, *objects]) > oracle.stat().st_mtime:
        subprocess.run(
            ["python3", str(ROOT / "harness/slot.py"), "ghidra", "--",
             "clang++", "-std=c++11", "-O2", "-w", "-arch", "arm64", "-D__TERMINAL__",
             "-DOPACTION_DEBUG", f"-I{GHIDRA}", str(source), *map(str, objects), "-lz", "-o", str(oracle)],
            check=True, cwd=ROOT,
        )
    if not blood.exists() or max(p.stat().st_mtime for p in blood_sources) > blood.stat().st_mtime:
        subprocess.run(
            [sys.executable, "-I", str(ROOT / "harness/lane.py"), package, "run", f"{package}.main", str(blood)],
            check=True, cwd=ROOT,
        )
    return oracle, blood


def compare(oracle, blood, mode, first, count, corrupt=()):
    args = [mode, str(count), str(first)]
    different, seen = [], 0
    mutations = set(corrupt)
    with subprocess.Popen([oracle, *args], stdout=subprocess.PIPE) as expected:
        with subprocess.Popen([blood, *args], stdout=subprocess.PIPE) as actual:
            for index, (want, got) in enumerate(zip_longest(expected.stdout, actual.stdout), first):
                seen += 1
                if index in mutations and got is not None:
                    got = b"deliberate corruption\n"
                if want != got:
                    different.append(index)
                    if len(different) <= 10:
                        print(f"{mode} case {index}\n  Ghidra: {want!r}\n  Blood:  {got!r}", file=sys.stderr)
    if expected.returncode or actual.returncode or seen != count:
        raise SystemExit(
            f"{mode}: oracle exit {expected.returncode}, Blood exit {actual.returncode}, "
            f"expected {count} cases and read {seen}"
        )
    print(f"{mode}: {seen - len(different)}/{seen} exact")
    return different


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("range", "float", "word"))
    parser.add_argument("--count", type=int, default=10000)
    parser.add_argument("--first", type=int, default=0)
    parser.add_argument("--corrupt", nargs="*", type=int, default=())
    args = parser.parse_args()
    if args.count < 1 or args.first < 0 or any(
        not args.first <= case < args.first + args.count for case in args.corrupt
    ):
        parser.error("Select a nonempty, nonnegative span containing all corruption cases")
    oracle, blood = build("drange", ROOT / "harness/drange_judge.cc")
    different = compare(oracle, blood, args.mode, args.first, args.count, args.corrupt)
    return int(different != sorted(set(args.corrupt)))


if __name__ == "__main__":
    raise SystemExit(main())
