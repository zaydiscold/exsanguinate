"""Exercise every installed stringmatch with synthetic text, without running a decompiler."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

DEFAULT = Path("/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests")


def witness(pattern):
    # Ghidra 12.0.3's fixtures only need literals, anchors, wildcards and two classes.
    sample = re.sub(r"\\(.)|\.\*?|\[0-3\]|\[,;\]| \*|[\^$]",
                    lambda m: m[1] if m[1] else {
                        ".": "x", ".*": "xyz", "[0-3]": "2", "[,;]": ",",
                        " *": "  ", "^": "", "$": "",
                    }[m[0]], pattern)
    if not re.search(pattern, sample, re.ASCII):
        raise ValueError(f"Cannot produce a witness for {pattern!r}")
    return sample


def count(patterns, lines):
    # Matches consume whole consecutive lines. Retry a failed continuation
    # as the beginning of a new match on the same line.
    compiled = [re.compile(pattern, re.ASCII) for pattern in patterns]
    hits = index = 0
    for line in lines:
        if compiled[index].search(line):
            index += 1
            if index == len(compiled):
                hits += 1
                index = 0
        elif index:
            index = int(bool(compiled[0].search(line)))
    return hits


def prepare(path):
    root = ET.parse(path)
    checks = root.findall("stringmatch")
    patterns = [[s.lstrip(" \t") for s in check.text.splitlines()] for check in checks]
    lines = [witness(p) for group in patterns for p in group]
    for check, group in zip(checks, patterns):
        expected = count(group, lines)
        if expected == 0:
            raise ValueError(f"No witness for {path}: {check.get('name')}")
        check.set("min", str(expected))
        check.set("max", str(expected))
    return root, "\n".join(lines), len(checks)


def run(binary, folder):
    fixtures = sorted(folder.glob("*.xml"))
    if not fixtures:
        raise ValueError(f"No test fixtures in {folder}")
    checks = 0
    with tempfile.TemporaryDirectory(prefix="sang-datatest-") as work:
        xml = Path(work) / "test.xml"
        text = Path(work) / "output.c"
        for invalid in (b"", b"\xff"):
            text.write_bytes(invalid)
            result = subprocess.run([binary, "datatest", "check", fixtures[0], text],
                                    capture_output=True, timeout=30)
            if result.returncode != 2:
                raise SystemExit(f"Expected invalid C text to fail with 2, got {result.returncode}")
        for fixture in fixtures:
            root, sample, n = prepare(fixture)
            root.write(xml, encoding="utf-8")
            text.write_text(sample, encoding="utf-8")
            expected_hits = [int(item.get("min")) for item in root.findall("stringmatch")]
            for expected in (0, 1):
                if expected:
                    # Deliberately corrupt one expected count per fixture.
                    first = root.find("stringmatch")
                    changed = str(int(first.get("min")) + 1)
                    first.set("min", changed)
                    first.set("max", changed)
                    root.write(xml, encoding="utf-8")
                result = subprocess.run([binary, "datatest", "check", xml, text],
                                        capture_output=True, text=True, timeout=30)
                if result.returncode != expected:
                    raise SystemExit(f"{fixture.name}: expected {expected}, got {result.returncode}\n"
                                     f"{result.stderr}\n{result.stdout}")
                report = json.loads(result.stdout)
                hits = [item["count"] for item in report["checks"]]
                totals = report["passed"], report["mismatched"], report["unsupported"]
                if hits != expected_hits or totals != (n - expected, expected, 0):
                    raise SystemExit(f"{fixture.name}: incorrect counts or statuses: {report}")
            checks += n
    print(f"{checks} synthetic text matches across {len(fixtures)} fixtures, "
          f"{len(fixtures)} altered counts detected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--fixtures", type=Path, default=DEFAULT)
    args = parser.parse_args()
    run(args.binary, args.fixtures)
