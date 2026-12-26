"""Run python3 harness/decompiler_image_check.py PATH_TO_SANG."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET


DEFAULT_FIXTURES = Path(
    "/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests"
)


def address(element):
    offset = element.attrib["offset"]
    if offset.lower().startswith("0x"):
        base = 16
    elif offset.startswith("0"):
        base = 8
    else:
        base = 10
    return {"space": element.attrib["space"], "offset": int(offset, base)}


def reference(path):
    root = ET.parse(path).getroot()
    if root.tag != "decompilertest":
        raise ValueError(f"{path}: expected a decompilertest root")
    (image,) = root.findall("binaryimage")
    chunks, symbols = [], []
    for element in image:
        record = address(element)
        if element.tag == "bytechunk":
            record["hex"] = bytes.fromhex(element.text or "").hex()
            record["readonly"] = element.get("readonly") in {"true", "1", "yes"}
            chunks.append(record)
        elif element.tag == "symbol":
            record["name"] = element.attrib["name"]
            symbols.append(record)
        else:
            raise ValueError(f"{path}: unexpected image element {element.tag!r}")
    return {"arch": image.attrib["arch"], "chunks": chunks, "symbols": symbols}


def run_image(binary, path, status):
    run = subprocess.run(
        [binary, "datatest", "image", path],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if run.returncode != status:
        raise ValueError(
            f"{path.name}: expected exit {status}, got {run.returncode}\n"
            f"stdout: {run.stdout[:500]}\nstderr: {run.stderr[:500]}"
        )
    return run.stdout


def check_valid(binary, path):
    expected = reference(path)
    actual = json.loads(run_image(binary, path, 0))
    # Normalize object key order while distinguishing booleans from integers.
    expected_json = json.dumps(expected, sort_keys=True)
    actual_json = json.dumps(actual, sort_keys=True)
    if actual_json != expected_json:
        first = next(
            (i for i, (a, b) in enumerate(zip(actual_json, expected_json)) if a != b),
            min(len(actual_json), len(expected_json)),
        )
        raise ValueError(
            f"{path.name}: JSON differs at character {first}\n"
            f"expected: {expected_json[first:first + 160]}\n"
            f"actual:   {actual_json[first:first + 160]}"
        )


def wrap(content):
    return f'<decompilertest><binaryimage arch="test">{content}</binaryimage></decompilertest>'


def chunk(content, attrs='space="ram" offset="0"'):
    return f"<bytechunk {attrs}>{content}</bytechunk>"


VALID_EDGE = wrap(
    chunk(" aB\tCD\r\nEF ", 'space="a&amp;b" offset="0XFF" readonly="false"')
    + chunk("7F", 'space="ram" offset="0xffffffffffffffff" readonly="1"')
    + '<symbol space="ram" offset="010" name="caf&#233; &quot;A&amp;B&quot;"/>'
    + '<symbol space="ram" offset="42" name="slash\\tab&#9;"/>'
)

INVALID = {
    "wrong-root": "<binaryimage arch='test'/>",
    "no-image": "<decompilertest><script/></decompilertest>",
    "no-arch": "<decompilertest><binaryimage/></decompilertest>",
    "repeated-image": wrap("").replace("</decompilertest>", '<binaryimage arch="test"/></decompilertest>'),
    "extra-root": wrap("") + "<extra/>",
    "unclosed": wrap(chunk("AA")).replace("</bytechunk>", ""),
    "bad-hex": wrap(chunk("0g")),
    "odd-hex": wrap(chunk("ABC")),
    "split-byte": wrap(chunk("A B")),
    "missing-space": wrap(chunk("AA", 'offset="0"')),
    "missing-offset": wrap(chunk("AA", 'space="ram"')),
    "bad-offset": wrap(chunk("AA", 'space="ram" offset="0x123tail"')),
    "negative-offset": wrap(chunk("AA", 'space="ram" offset="-1"')),
    "overflow-offset": wrap(chunk("AA", 'space="ram" offset="0x10000000000000000"')),
    "overflow-chunk": wrap(chunk("AABB", 'space="ram" offset="0xffffffffffffffff"')),
    "bad-readonly": wrap(chunk("AA", 'space="ram" offset="0" readonly="maybe"')),
    "nested-tag": wrap(chunk("AA<extra/>")),
    "unknown-record": wrap('<entry space="ram" offset="0"/>'),
    "missing-name": wrap('<symbol space="ram" offset="0"/>'),
    "symbol-text": wrap('<symbol space="ram" offset="0" name="fn">unexpected</symbol>'),
    "image-text": wrap("unexpected"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES)
    args = parser.parse_args()
    fixtures = sorted(args.fixtures.glob("*.xml"))
    if not fixtures:
        parser.error(f"no XML fixtures in {args.fixtures}")

    binary = args.sang.resolve()
    try:
        for path in fixtures:
            check_valid(binary, path)

        with tempfile.TemporaryDirectory(prefix="sang-datatest-image-") as directory:
            work = Path(directory)
            edge = work / "valid-edge.xml"
            edge.write_text(VALID_EDGE, encoding="utf-8")
            check_valid(binary, edge)
            for name, malformed in INVALID.items():
                path = work / f"{name}.xml"
                path.write_text(malformed, encoding="utf-8")
                run_image(binary, path, 2)
    except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
    print(f"{len(fixtures)} Ghidra fixtures, 1 valid edge case, and {len(INVALID)} invalid cases passed")


if __name__ == "__main__":
    main()
