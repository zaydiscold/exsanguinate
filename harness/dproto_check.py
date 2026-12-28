"""Differentially check dproto against the installed Ghidra decompiler.

The oracle writes seeded inputs to a temporary file. The Blood process reads
only that file and the installed specifications. Each stdout row is compared
byte for byte. Deprecated language entries are included in the inventory.
"""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import zip_longest
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/lanes/dproto"
DEFAULT_GHIDRA = Path("/Applications/ghidra_12.0.3")
CATEGORIES = {"OK", "ERR", "M", "E", "C", "P", "S", "T"}


@dataclass(frozen=True)
class Selection:
    target: str
    sla: Path
    pspec: Path
    cspec: Path
    truncations: tuple


def enumerate_selections(ghidra):
    processors = ghidra / "Ghidra/Processors"
    by_name = {}
    for ext in ("sla", "pspec", "cspec"):
        for file in sorted(processors.rglob(f"*.{ext}")):
            by_name.setdefault(file.name, []).append(file)

    def resolve(folder, name):
        path = folder / name
        if path.is_file():
            return path
        candidates = by_name.get(name, [])
        if len(candidates) == 1:
            return candidates[0]
        if candidates:
            return max(candidates, key=lambda file: len(os.path.commonpath((folder, file))))
        return path

    for path in sorted(processors.rglob("*.ldefs")):
        for lang in ElementTree.parse(path).getroot().findall("language"):
            truncations = tuple(value for trunc in lang.findall("truncate_space")
                                for value in (trunc.attrib["space"], trunc.attrib["size"]))
            for spec in lang.findall("compiler"):
                yield Selection(
                    f"{lang.attrib['id']}:{spec.attrib['id']}",
                    resolve(path.parent, lang.attrib["slafile"]),
                    resolve(path.parent, lang.attrib["processorspec"]),
                    resolve(path.parent, spec.attrib["spec"]),
                    truncations,
                )


def build_judge(ghidra):
    BUILD.mkdir(parents=True, exist_ok=True)
    cpp = ghidra / "Ghidra/Features/Decompiler/src/decompile/cpp"
    objects = sorted(path for path in (ROOT / "build/oracle/obj").glob("*.o")
                     if path.name != "consolemain.o")
    if not objects:
        raise SystemExit("Ghidra oracle objects are missing. Run harness/oracle_build.sh first.")
    compiler = os.environ.get("CXX", "clang++")
    subprocess.run([compiler, "-std=c++11", "-O2", "-arch", "arm64",
                    "-D__TERMINAL__", "-DOPACTION_DEBUG", f"-I{cpp}",
                    str(ROOT / "harness/dproto_judge.cc"), *map(str, objects),
                    "-lz", "-o", str(BUILD / "dproto_judge")], check=True)


def command(argv):
    return subprocess.run(argv, capture_output=True, check=True, timeout=50).stdout.splitlines()


def compare(expected, actual):
    return [(index, lhs, rhs)
            for index, (lhs, rhs) in enumerate(zip_longest(expected, actual), 1)
            if lhs != rhs]


def pointer_order_only(expected, actual):
    """Identify changes in Ghidra's pointer ordering between entries in one group."""
    if not expected or not actual or not expected.startswith(b"T ") or not actual.startswith(b"T "):
        return False
    left = expected.split()
    right = actual.split()
    if left[:2] != right[:2] or Counter(left[2:]) != Counter(right[2:]):
        return False

    def project(tokens):
        groups = []
        entries = defaultdict(list)
        for token in tokens:
            entry = token.partition(b"#")[2]
            groups.append(entry.partition(b":")[0])
            entries[entry].append(token)
        return groups, entries

    return project(left[2:]) == project(right[2:])


def test_comparison():
    expected = [b"OK", b"M abi 0 0 0 0", b"E 1", b"P 0@register:0:8", b"T 0", b"C 0 0"]
    mutations = list(expected)
    mutations[2] = b"E 2"
    mutations[3] = b"P 0@register:1:8"
    mutations.pop()
    mutations += [b"C 1 0", b"E 4"]
    observed = compare(expected, mutations)
    assert observed == [(3, b"E 1", b"E 2"),
                        (4, b"P 0@register:0:8", b"P 0@register:1:8"),
                        (6, b"C 0 0", b"C 1 0"),
                        (7, None, b"E 4")], observed
    assert compare(expected, expected[:-1]) == [(6, b"C 0 0", None)]
    first = b"1:0:11001@register:1:1#0:register:1:1:0:1"
    second = b"2:0:00101@register:1:2#0:register:1:2:0:2"
    order = b" ".join((b"T 0", first, second))
    reversed_order = b" ".join((b"T 0", second, first))
    assert len(compare([order], [reversed_order])) == 1
    assert pointer_order_only(order, reversed_order)
    assert not pointer_order_only(order, reversed_order.replace(b"00101", b"11001"))
    assert not pointer_order_only(order.replace(b"#0:", b"#1:", 1), reversed_order.replace(b"#0:", b"#1:", 1))
    print("Comparator detected five planted differences and kept pointer order separate from flags.")


def describe_failure(selection, exc):
    stderr = getattr(exc, "stderr", b"") or b""
    return f"{selection.target}: {exc}\n{stderr.decode(errors='replace')}"


def check_one(ghidra, selection, raw, queries, count):
    if queries.exists():
        queries.unlink()
    expected = command([str(BUILD / "dproto_judge"), str(ghidra), selection.target,
                        str(raw), str(queries), str(count)])
    if selection.sla.is_file():
        actual = command([str(BUILD / "dproto_check"), str(selection.sla), str(selection.pspec),
                          str(selection.cspec), str(queries), *selection.truncations])
    else:
        actual = [f"ERR Could not find .sla file for {selection.target}".encode()]
    return expected, actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", type=Path, default=DEFAULT_GHIDRA)
    parser.add_argument("--count", type=int, default=2304, help="seeded signatures per prototype")
    parser.add_argument("--filter", default=".", help="regex matching language:compiler selection")
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--details", type=int, default=4)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        test_comparison()
        return 0
    if args.count < 0:
        parser.error("--count must be nonnegative")
    if not args.skip_build:
        build_judge(args.ghidra)
        subprocess.run(["python3", "-I", "harness/lane.py", "dproto", "run", "dproto.main",
                        str(BUILD / "dproto_check")], cwd=ROOT, check=True)
    selections = [s for s in enumerate_selections(args.ghidra) if re.search(args.filter, s.target)]
    stop = None if args.limit is None else args.start + args.limit
    selections = selections[args.start:stop]
    if not selections:
        parser.error("no matching language/compiler selections")
    totals = Counter()
    bad = 0
    different = 0
    order_only = 0
    failures = Counter()
    with TemporaryDirectory(prefix="judge-", dir=BUILD) as scratch:
        scratch = Path(scratch)
        raw = scratch / "zero.bin"
        raw.write_bytes(bytes(64))
        queries = scratch / "queries.txt"
        for selection in selections:
            try:
                expected, actual = check_one(args.ghidra, selection, raw, queries, args.count)
            except (subprocess.SubprocessError, OSError) as exc:
                print(describe_failure(selection, exc), flush=True)
                bad += 1
                continue
            lines = compare(expected, actual)
            if lines:
                bad += 1
                different += len(lines)
                ordered = sum(pointer_order_only(lhs, rhs) for _, lhs, rhs in lines)
                order_only += ordered
                print(f"{selection.target}: {len(lines)} differences ({ordered} allocation-order only)", flush=True)
                for index, lhs, rhs in lines[:args.details]:
                    print(f"  line {index}\n    oracle {lhs!r}\n    Blood  {rhs!r}", flush=True)
            elif expected and expected[0].startswith(b"ERR "):
                failures[expected[0].decode(errors="replace")] += 1
            for line in expected:
                category = line.split(b" ", 1)[0].decode("ascii", errors="replace")
                if category in CATEGORIES:
                    totals[category] += 1
    print(f"{len(selections)} selections, {bad} with differences or process failures, "
          f"{different} differing rows ({order_only} allocation-order only, "
          f"{different - order_only} unexplained), {sum(totals.values())} oracle rows")
    print(" ".join(f"{key}={value}" for key, value in sorted(totals.items())))
    for reason, count in failures.items():
        print(f"{count} matched refusal(s): {reason}")
    return int(bad != 0)


if __name__ == "__main__":
    raise SystemExit(main())
