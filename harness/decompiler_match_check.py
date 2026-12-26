#!/usr/bin/env python3
"""Exercise sang's datatest check command with a Ghidra 12.0.3 fixture."""

import argparse
import json
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


FIXTURE = Path(
    "/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/"
    "src/decompile/datatests/boolless.xml"
)
LISTING = """void boolless(void)
{
    if (uINTMEM52 < 0xb) {
        return;
    }
}
"""


def check(binary, fixture, listing_file, listing, code, expected):
    listing_file.write_bytes(listing.encode("utf-8"))
    result = subprocess.run(
        [str(binary), "datatest", "check", str(fixture), str(listing_file)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != code:
        raise AssertionError(
            f"{fixture.name}: expected exit {code}, got {result.returncode}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    report = json.loads(result.stdout)
    observed = [(row["status"], row["count"]) for row in report["checks"]]
    if observed != expected:
        raise AssertionError(f"{fixture.name}: expected {expected}, got {report}")
    for status, key in (
        ("pass", "passed"),
        ("mismatch", "mismatched"),
        ("unsupported", "unsupported"),
    ):
        total = sum(want == status for want, _ in expected)
        if report[key] != total:
            raise AssertionError(f"{fixture.name}: expected {key}={total}, got {report}")
    return report["checks"]


def variant(source, target, checks):
    tree = ET.parse(source)
    root = tree.getroot()
    for row in root.findall("stringmatch"):
        root.remove(row)
    for name, low, high, pattern in checks:
        ET.SubElement(root, "stringmatch", name=name, min=str(low), max=str(high)).text = (
            pattern
        )
    tree.write(target, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    parser.add_argument("--fixture", type=Path, default=FIXTURE)
    args = parser.parse_args()
    binary = args.sang.resolve()
    if not args.fixture.is_file():
        parser.error(f"Ghidra boolless.xml fixture missing: {args.fixture}")

    with tempfile.TemporaryDirectory(prefix="sang-datatest-") as temp:
        base = Path(temp)
        listing = base / "listing.c"
        check(binary, args.fixture, listing, LISTING, 0, [("pass", 1), ("pass", 0)])
        check(
            binary,
            args.fixture,
            listing,
            LISTING.replace("< 0xb", "< 0xc") + "value = value << 7;\n",
            1,
            [("mismatch", 0), ("mismatch", 1)],
        )

        multiline = base / "multiline.xml"
        variant(
            args.fixture,
            multiline,
            [
                ("restart after partial match", 2, 2, "    ^begin$\n\t^end$"),
                ("one count per line", 1, 1, "token"),
                ("literal escaped punctuation", 1, 1, r'\> \" \& \-'),
                ("no blank line after terminal newline", 0, 0, "^$"),
            ],
        )
        rows = check(
            binary,
            multiline,
            listing,
            'begin\nbegin\nend\ntoken token\n> " & -\nbegin\nend\n',
            0,
            [("pass", 2), ("pass", 1), ("pass", 1), ("pass", 0)],
        )
        if rows[0]["name"] != "restart after partial match":
            raise AssertionError(rows)

        unsupported = base / "unsupported.xml"
        variant(
            args.fixture,
            unsupported,
            [
                ("backreference", 1, 1, r"(token) \1"),
                ("malformed regex", 0, 0, "["),
                ("valid mismatch", 1, 1, "^missing$"),
                ("valid pass", 1, 1, "^token token$"),
            ],
        )
        rows = check(
            binary,
            unsupported,
            listing,
            "token token",
            2,
            [("unsupported", None), ("unsupported", None), ("mismatch", 0), ("pass", 1)],
        )
        for row in rows[:2]:
            if not row.get("diagnostic") or row.get("pattern_line") != 1:
                raise AssertionError(row)

    print("sang datatest check passed 4 cases")


if __name__ == "__main__":
    main()
