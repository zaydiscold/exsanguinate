"""Run python3 harness/project_summary_check.py /path/to/sang."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


SAMPLE = """<?xml version="1.0"?>
<!DOCTYPE PROGRAM SYSTEM "missing.dtd">
<PROGRAM NAME="A &amp; B &quot;café&quot;" EXE_PATH="/unavailable"
         EXE_FORMAT="Executable and Linking Format (ELF)" IMAGE_BASE="00400000">
  <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:gcc" ENDIAN="little"/>
  <PROGRAM_ENTRY_POINTS>
    <PROGRAM_ENTRY_POINT ADDRESS="0040000a"/>
    <PROGRAM_ENTRY_POINT ADDRESS="overlay::ram:00002006"></PROGRAM_ENTRY_POINT>
  </PROGRAM_ENTRY_POINTS>
  <MEMORY_MAP>
    <MEMORY_SECTION NAME=".text" START_ADDR="0040000a" LENGTH="0x10" PERMISSIONS="rx">
      <MEMORY_CONTENTS NAME=".text" START_ADDR="0040000a" LENGTH="0x10"
                       PERMISSIONS="rx" FILE_NAME="missing.bytes" FILE_OFFSET="0x0">
      </MEMORY_CONTENTS>
    </MEMORY_SECTION>
    <MEMORY_SECTION NAME=".bss" START_ADDR="00400100" LENGTH="5"/>
    <MEMORY_SECTION NAME="partial" START_ADDR="overlay::ram:00002000" LENGTH="12" PERMISSIONS="rw">
      <MEMORY_CONTENTS START_ADDR="overlay::ram:00002008" LENGTH="2" FILE_NAME="missing.bytes" FILE_OFFSET="0x12"/>
      <MEMORY_CONTENTS START_ADDR="overlay::ram:00002001" LENGTH="4" FILE_NAME="missing.bytes" FILE_OFFSET="2"/>
      <MEMORY_CONTENTS START_ADDR="overlay::ram:00002003" LENGTH="3" FILE_NAME="missing.bytes" FILE_OFFSET="4"/>
    </MEMORY_SECTION>
    <MEMORY_SECTION NAME="mapped" START_ADDR="0000beef" LENGTH="2" PERMISSIONS="">
      <BYTE_MAPPED SOURCE_ADDRESS="0040000a"/>
    </MEMORY_SECTION>
    <MEMORY_SECTION NAME="last" START_ADDR="ffffffffffffffff" LENGTH="1">
      <MEMORY_CONTENTS FILE_NAME="missing.bytes" FILE_OFFSET="0xffffffffffffffff"/>
    </MEMORY_SECTION>
  </MEMORY_MAP>
  <EXTENSION><MEMORY_MAP><MEMORY_SECTION/></MEMORY_MAP></EXTENSION>
</PROGRAM>
"""


def section(attributes, body=""):
    return f"<MEMORY_SECTION {attributes}>{body}</MEMORY_SECTION>"


def with_map(*sections):
    return "<PROGRAM><MEMORY_MAP>" + "".join(sections) + "</MEMORY_MAP></PROGRAM>"


def check(sang, work):
    path = work / "input.xml"

    def run(xml):
        path.write_text(xml, encoding="utf-8")
        return subprocess.run(
            [sang, "project", "summary", path], cwd=work,
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )

    def read(xml):
        result = run(xml)
        assert result.returncode == 0, (result.returncode, result.stderr)
        return json.loads(result.stdout)

    summary = read(SAMPLE)
    assert summary["program"] == {
        "NAME": 'A & B "café"', "EXE_PATH": "/unavailable",
        "EXE_FORMAT": "Executable and Linking Format (ELF)", "IMAGE_BASE": "00400000",
    }, summary
    assert summary["processor"] == {
        "NAME": "x86", "LANGUAGE_PROVIDER": "x86:LE:64:default:gcc", "ENDIAN": "little",
    }, summary
    assert summary["entry_points"] == ["0040000a", "overlay::ram:00002006"], summary

    keys = ("bytes", "initialized_bytes", "uninitialized_bytes", "unknown_bytes")
    memory = summary["memory_map"]
    assert tuple(memory[key] for key in keys) == (36, 24, 5, 7), memory
    blocks = memory["sections"]
    assert [(block["name"], block["start"], block["end_offset"], block["permissions"],
             *(block[key] for key in keys)) for block in blocks] == [
        (".text", "0040000a", "0x400019", "rx", 16, 16, 0, 0),
        (".bss", "00400100", "0x400104", "r", 5, 0, 5, 0),
        ("partial", "overlay::ram:00002000", "0x200b", "rw", 12, 7, 0, 5),
        ("mapped", "0000beef", "0xbef0", "", 2, 0, 0, 2),
        ("last", "ffffffffffffffff", "0xffffffffffffffff", "r", 1, 1, 0, 0),
    ], blocks
    assert blocks[3]["mapping"] == "BYTE_MAPPED", blocks[3]
    assert blocks[3]["mapped_from"] == "0040000a", blocks[3]
    no_map = read("<PROGRAM/>")
    assert all(no_map[key] is None for key in ("memory_map", "entry_points", "processor")), no_map
    empty = read("<PROGRAM><MEMORY_MAP/><PROGRAM_ENTRY_POINTS/></PROGRAM>")
    assert empty["entry_points"] == [] and empty["memory_map"]["sections"] == [], empty
    assert tuple(empty["memory_map"][key] for key in keys) == (0, 0, 0, 0), empty

    block = 'NAME="b" START_ADDR="0x1000" LENGTH="4"'
    contents = '<MEMORY_CONTENTS FILE_NAME="missing.bytes" FILE_OFFSET="0"'
    invalid = {
        "wrong root": "<OTHER/>",
        "no root": "<!-- empty -->",
        "mismatched tags": "<PROGRAM><MEMORY_MAP></PROGRAM>",
        "late XML error": SAMPLE + "<PROGRAM/>",
        "missing entry address": "<PROGRAM><PROGRAM_ENTRY_POINTS><PROGRAM_ENTRY_POINT/></PROGRAM_ENTRY_POINTS></PROGRAM>",
        "missing section address": with_map(section('NAME="b" LENGTH="4"')),
        "invalid section address": with_map(section('NAME="b" START_ADDR="xyz" LENGTH="4"')),
        "address literal overflow": with_map(section('NAME="b" START_ADDR="10000000000000000" LENGTH="1"')),
        "zero length": with_map(section('NAME="b" START_ADDR="0" LENGTH="0"')),
        "length literal overflow": with_map(section('NAME="b" START_ADDR="0" LENGTH="18446744073709551616"')),
        "inclusive range overflow": with_map(section('NAME="b" START_ADDR="ffffffffffffffff" LENGTH="2"')),
        "sum overflow": with_map(section('NAME="b" START_ADDR="0" LENGTH="0xffffffffffffffff"'),
                                 section('NAME="c" START_ADDR="ffffffffffffffff" LENGTH="1"')),
        "out of bounds content": with_map(section(block, contents + ' START_ADDR="1003" LENGTH="2"/>')),
        "content before section": with_map(section(block, contents + ' START_ADDR="0fff" LENGTH="1"/>')),
        "different content space": with_map(section(block, contents + ' START_ADDR="other:1000"/>')),
        "missing file offset": with_map(section(block, '<MEMORY_CONTENTS FILE_NAME="missing.bytes"/>')),
        "file offset overflow": with_map(section(block, '<MEMORY_CONTENTS FILE_NAME="missing.bytes" FILE_OFFSET="0xffffffffffffffff"/>')),
        "mixed mapped and file-backed": with_map(section(block, contents + '/><BIT_MAPPED SOURCE_ADDRESS="2000"/>')),
    }
    for case, xml in invalid.items():
        result = run(xml)
        assert result.returncode == 1 and not result.stdout and result.stderr, (
            case, result.returncode, result.stdout, result.stderr,
        )
    print(f"Project summary passed 3 valid and {len(invalid)} invalid XML cases")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    sang = parser.parse_args().sang.resolve()
    with tempfile.TemporaryDirectory(prefix="sang-project-summary-") as directory:
        check(sang, Path(directory))
