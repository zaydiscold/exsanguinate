"""Check export-xml and XML → JSON → XML → JSON with a built sanguinate."""

import argparse
import json
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


FIXTURE = """<?xml version="1.0" encoding="UTF-8"?>
<?program_dtd version="1"?>
<PROGRAM NAME="A &amp; B" EXE_FORMAT="ELF64" IMAGE_BASE="00400000">
  <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:gcc" ENDIAN="little"/>
  <MEMORY_MAP>
    <MEMORY_SECTION NAME=".text" START_ADDR="00400000" LENGTH="0x40" PERMISSIONS="rx"/>
    <MEMORY_SECTION NAME=".data" START_ADDR="00401000" LENGTH="0x20" PERMISSIONS="rw"/>
  </MEMORY_MAP>
  <COMMENTS>
    <COMMENT ADDRESS="00400000" TYPE="pre">α &amp; &lt;x&gt;&#13;&#10;&#9;tail</COMMENT>
  </COMMENTS>
  <BOOKMARKS>
    <BOOKMARK ADDRESS="00401000" TYPE="Note" CATEGORY="a&#9;b"
              DESCRIPTION="line&#10;two &quot;quoted&quot;"/>
  </BOOKMARKS>
  <PROGRAM_ENTRY_POINTS>
    <PROGRAM_ENTRY_POINT ADDRESS="00400000"/>
    <PROGRAM_ENTRY_POINT ADDRESS="00400020"/>
  </PROGRAM_ENTRY_POINTS>
  <SYMBOL_TABLE>
    <SYMBOL ADDRESS="00401000" NAME="data_α" NAMESPACE="outer::inner"
            TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>
  </SYMBOL_TABLE>
  <FUNCTIONS>
    <FUNCTION ENTRY_POINT="00400000" NAME="outer::actual_name">
      <ADDRESS_RANGE START="00400000" END="00400002"/>
      <ADDRESS_RANGE START="00400010" END="00400010"/>
      <REGULAR_CMT>Function &amp; comment</REGULAR_CMT>
      <REPEATABLE_CMT>Repeatable function comment</REPEATABLE_CMT>
      <TYPEINFO_CMT>int actual_name(void)</TYPEINFO_CMT>
    </FUNCTION>
  </FUNCTIONS>
  <MARKUP><MEMORY_REFERENCE ADDRESS="00400000" TO_ADDRESS="00401000"/></MARKUP>
</PROGRAM>
"""

# Optional headless post-script for an independent Ghidra-side import check.
GHIDRA_SCRIPT = """import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;

public class ExportXmlCheck extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address entry = toAddr(0x400000);
        Function function = getFunctionAt(entry);
        if (function == null || !function.getName().equals("actual_name") ||
            function.getBody().getNumAddresses() != 4 ||
            !function.getBody().contains(toAddr(0x400010))) {
            throw new IllegalStateException("unexpected function name or body " + (function == null ? "missing" : function.getName(true) + " in " + function.getParentNamespace().getName() + " body " + function.getBody()));
        }
        MemoryBlock text = currentProgram.getMemory().getBlock(".text");
        if (text == null || text.isInitialized() || !text.isExecute() || text.getSize() != 0x40) {
            throw new IllegalStateException("unexpected memory block");
        }
        byte[] actual = new byte[32];
        if (currentProgram.getMemory().getBytes(toAddr(0x401000), actual) != 32)
            throw new IllegalStateException("missing initialized data");
        for (int i = 0; i < actual.length; ++i)
            if (actual[i] != i+4) throw new IllegalStateException("data mismatch");
        println("EXPORT_XML_CHECK_OK " + function.getName(true) + " in " + function.getParentNamespace().getName());
    }
}
"""


def initialized_fixture():
    return FIXTURE.replace('PERMISSIONS="rw"/>', 'PERMISSIONS="rw">'
                           '<MEMORY_CONTENTS FILE_NAME="source.bytes" FILE_OFFSET="0x4"/>'
                           '</MEMORY_SECTION>')


def run(sang, *args):
    result = subprocess.run([sang, *args], capture_output=True, timeout=20)
    assert result.returncode == 0, (args, result.returncode, result.stderr.decode(errors="replace"))
    return result.stdout


def export(sang, directory, project):
    src = directory / "saved.json"
    src.write_text(json.dumps(project, ensure_ascii=False), encoding="utf-8")
    data = run(sang, "export-xml", src)
    assert b'<?program_dtd version="1"?>' in data
    root = ET.fromstring(data)
    assert root.tag == "PROGRAM"
    assert root.findall(".//MEMORY_CONTENTS") == []
    return data, root


def check_round_trip(sang, directory):
    original = directory / "original.xml"
    original.write_text(FIXTURE, encoding="utf-8")
    project = json.loads(run(sang, "import-xml", original))
    data, root = export(sang, directory, project)
    assert root.get("NAME") == "A & B"
    assert int(root.get("IMAGE_BASE"), 16) == 0x400000
    function = root.find("./FUNCTIONS/FUNCTION")
    assert function.get("NAME") == "outer::actual_name"
    assert function.find("REGULAR_CMT").text == "Function & comment"
    assert function.find("REPEATABLE_CMT").text == "Repeatable function comment"
    ranges = function.findall("ADDRESS_RANGE")
    assert [(int(r.get("START"), 16), int(r.get("END"), 16)) for r in ranges] == [
        (0x400000, 0x400002), (0x400010, 0x400010)
    ]
    assert root.find("./COMMENTS/COMMENT").text == "α & <x>\r\n\ttail"
    bookmark = root.find("./BOOKMARKS/BOOKMARK")
    assert bookmark.get("CATEGORY") == "a\tb"
    assert bookmark.get("DESCRIPTION") == 'line\ntwo "quoted"'
    assert len(root.findall("./MARKUP/MEMORY_REFERENCE")) == 1
    output = directory / "exported.xml"
    output.write_bytes(data)
    assert json.loads(run(sang, "import-xml", output)) == project


def check_analyze_schema(sang, directory):
    analyze = {
        "bloodwork_project": 1,
        "format": "Mach-O 64",
        "processor": "aarch64",
        "entry": "0x4010",
        "regions": [
            {"address": "0x4000", "name": "__text", "code": True, "writable": False,
             "size": 64, "file_offset": 16}
        ],
        "functions": [
            {"address": "0x4010", "end": "0x4014", "import": False, "name": "_actual<&",
             "c": "a made-up signature", "references": [{"at": "0x4010", "to": "0x4030", "kind": "call"}]},
            {"address": "0x4030", "end": "0x4034", "import": True, "name": "_stub"},
        ],
        "strings": [{"address": "0x4034", "file_offset": 0x44, "text": "no byte sidecar"}],
    }
    _, root = export(sang, directory, analyze)
    assert root.get("NAME") == "saved.json"
    assert root.find("./PROCESSOR").get("LANGUAGE_PROVIDER") == "AARCH64:LE:64:AppleSilicon:default"
    assert int(root.find("./PROGRAM_ENTRY_POINTS/PROGRAM_ENTRY_POINT").get("ADDRESS"), 16) == 0x4010
    region = root.find("./MEMORY_MAP/MEMORY_SECTION")
    assert region.get("PERMISSIONS") == "rx"
    assert int(region.get("LENGTH"), 16) == 64
    functions = root.findall("./FUNCTIONS/FUNCTION")
    assert [f.get("NAME") for f in functions] == ["_actual<&", "_stub"]
    assert int(functions[0].find("ADDRESS_RANGE").get("END"), 16) == 0x4013
    assert root.find(".//TYPEINFO_CMT") is None
    assert root.find(".//DEFINED_DATA") is None


def check_qualified(sang, directory):
    _, root = export(sang, directory, {
        "bloodwork_project": 1,
        "functions": [
            {"address": "overlay::ram:0x00002006", "name": "ns::kept",
             "ranges": [{"start": "overlay::ram:00002006", "end": "overlay::ram:0x00002008"}]},
            {"address": "ffffffffffffffff", "name": "last",
             "ranges": [{"start": "0xffffffffffffffff", "end": "0x10000000000000000"}]},
        ],
        "labels": [{"address": "overlay::ram:00002006", "name": "elsewhere", "primary": False}],
        "comments": [{"address": "overlay::ram:00002007", "type": "EOL", "text": "a\x01b\uffff"}],
    })
    example, last = root.findall("./FUNCTIONS/FUNCTION")
    assert example.get("ENTRY_POINT") == "overlay::ram:00002006"
    assert example.find("ADDRESS_RANGE").get("END") == "overlay::ram:00002007"
    assert last.find("ADDRESS_RANGE").get("END") == "ffffffffffffffff"
    assert root.find(".//SYMBOL").get("PRIMARY") == "n"
    assert root.find(".//COMMENT").get("TYPE") == "end-of-line"
    assert root.find(".//COMMENT").text == "a\ufffdb\ufffd"


def check_invalid(sang, directory):
    path = directory / "invalid.json"
    path.write_text('{"bloodwork_project":1,"functions":[{"name":"no address"}]}')
    result = subprocess.run([sang, "export-xml", path], capture_output=True, timeout=20)
    assert result.returncode != 0 and result.stdout == b"", result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sanguinate", nargs="?", type=Path)
    parser.add_argument("--ghidra-fixture", type=Path,
                        help="write original.xml and ExportXmlCheck.java into a new directory")
    args = parser.parse_args()
    if args.ghidra_fixture:
        args.ghidra_fixture.mkdir()
        (args.ghidra_fixture / "source.bytes").write_bytes(bytes(range(36)))
        (args.ghidra_fixture / "original.xml").write_text(initialized_fixture(), encoding="utf-8")
        (args.ghidra_fixture / "ExportXmlCheck.java").write_text(GHIDRA_SCRIPT, encoding="utf-8")
    if args.sanguinate is None:
        if args.ghidra_fixture is None:
            parser.error("supply a built sanguinate or --ghidra-fixture")
        return
    sang = args.sanguinate.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        check_round_trip(sang, directory)
        check_analyze_schema(sang, directory)
        check_qualified(sang, directory)
        check_invalid(sang, directory)
    print("Ghidra Program XML export and round trip passed")


if __name__ == "__main__":
    main()
