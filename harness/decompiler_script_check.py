"""Compare Sang's datatest script reader with the installed Ghidra fixtures."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET


FIXTURES = Path(
    "/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests"
)


def fixture_expected(path):
    root = ET.parse(path).getroot()
    commands = [
        (command.text or "").replace("\r", "").replace("\n", " ")
        for script in root.findall("script")
        for command in script
    ]
    checks = []
    for check in root.findall("stringmatch"):
        pattern = check.text or ""
        lines = [line.lstrip(" \t") for line in pattern.split("\n")]
        if not lines[-1]:
            lines.pop()
        checks.append(
            dict(name=check.attrib["name"], low=int(check.attrib["min"]),
                 high=int(check.attrib["max"]), lines=lines)
        )
    if not commands or not checks:
        raise ValueError(f"{path}: fixture lacks commands or expectations")
    return dict(commands=commands, checks=checks)


def invoke(binary, path, status):
    result = subprocess.run(
        [str(binary), "datatest", "script", str(path)],
        capture_output=True, timeout=15,
    )
    if result.returncode != status:
        raise ValueError(
            f"{path.name}: expected exit {status}, got {result.returncode}. "
            f"stderr={result.stderr!r}, stdout={result.stdout!r}"
        )
    return result.stdout


def check_json(binary, path, expected):
    actual = json.loads(invoke(binary, path, 0))
    # Compare canonical JSON so booleans and floating-point bounds cannot pass as integers.
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"{path.name}: expected {expected!r}, got {actual!r}")


def check_synthetic(binary, directory):
    image = "<binaryimage/>"
    script = "<script><com>quit</com></script>"
    check = '<stringmatch name="test" min="0" max="1">regex</stringmatch>'
    valid = directory / "text.xml"
    valid.write_text(
        '<decompilertest>' + image + '<script>'
        '<com> echo &quot;café&quot;\n<![CDATA[<raw>&]]><!-- hidden --></com>'
        '<com/>'
        '</script><script><com>quit</com></script>'
        '<stringmatch name="x &amp; y" min="0" max="18446744073709551615">'
        ' \tfirst\\d+  \n \t\n  second &lt; <![CDATA[&]]>\n \t'
        '</stringmatch></decompilertest>',
        encoding="utf-8",
    )
    check_json(
        binary, valid,
        dict(commands=[' echo "café" <raw>&', "", "quit"], checks=[
            dict(name="x & y", low=0, high=2**64 - 1,
                 lines=[r"first\d+  ", "", "second < &"]),
        ]),
    )

    invalid = {
        "wrong-root": f"<binaryimage>{script}{check}</binaryimage>",
        "missing-image": script + check,
        "missing-script": image + check,
        "missing-check": image + script,
        "unknown-child": image + script + check + "<unknown/>",
        "missing-name": image + script + re.sub(r' name="[^"]*"', "", check),
        "missing-min": image + script + check.replace(' min="0"', ""),
        "missing-max": image + script + check.replace(' max="1"', ""),
        "negative-bound": image + script + check.replace('min="0"', 'min="-1"'),
        "overflowing-bound": image + script + check.replace('max="1"', 'max="18446744073709551616"'),
        "trailing-junk": image + script + check.replace('max="1"', 'max="1x"'),
        "inverted-bounds": image + script + check.replace('min="0"', 'min="2"'),
        "empty-pattern": image + script + check.replace("regex", " \t"),
        "nested-pattern": image + script + check.replace("regex", "<tag/>regex"),
        "nested-command": image + script.replace("quit", "<tag/>quit") + check,
        "mismatched-tag": image + script + check.replace("</stringmatch>", "</bad>"),
        "truncated": "<decompilertest>" + image + script + check,
        "extra-root": "<decompilertest>" + image + script + check + "</decompilertest><extra/>",
    }
    for name, xml in invalid.items():
        path = directory / f"{name}.xml"
        if name not in {"wrong-root", "truncated", "extra-root"}:
            xml = f"<decompilertest>{xml}</decompilertest>"
        path.write_text(xml, encoding="utf-8")
        invoke(binary, path, 2)
    return len(invalid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    parser.add_argument("--fixtures", type=Path, default=FIXTURES)
    args = parser.parse_args()
    fixtures = sorted(args.fixtures.glob("*.xml"))
    if not fixtures:
        parser.error(f"no XML fixtures found in {args.fixtures}")
    binary = args.sang.resolve()
    for path in fixtures:
        check_json(binary, path, fixture_expected(path))
    with tempfile.TemporaryDirectory() as folder:
        rejected = check_synthetic(binary, Path(folder))
    print(f"{len(fixtures)} Ghidra fixtures and 1 synthetic fixture matched, {rejected} invalid inputs rejected")


if __name__ == "__main__":
    main()
