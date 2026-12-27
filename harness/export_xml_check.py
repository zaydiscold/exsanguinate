"""Check export-xml and XML → JSON → XML → JSON with a built exsanguinate."""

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


RECORDS = """<PROGRAM NAME="declarations" EXE_PATH="inert.bin">
  <DESCRIPTION>comments &amp; data</DESCRIPTION>
  <INFO_SOURCE TOOL="example" FILE="metadata.txt"/>
  <PROCESSOR NAME="x86" FAMILY="example" ADDRESS_MODEL="flat"/>
  <COMPILER NAME="example"/>
  <DATATYPES>
    <STRUCTURE NAME="Box" NAMESPACE="/one" SIZE="0x8">
      <MEMBER NAME="child" OFFSET="0x0" DATATYPE="Box *" DATATYPE_NAMESPACE="/one" SIZE="0x8">
        <REGULAR_CMT><![CDATA[var <T>]]></REGULAR_CMT><REPEATABLE_CMT>nested</REPEATABLE_CMT>
      </MEMBER>
    </STRUCTURE>
    <ENUM NAME="Flags" NAMESPACE="/two" SIZE="0x8">
      <ENUM_ENTRY NAME="WIDE" VALUE="0x1000000000000001" COMMENT=""/>
    </ENUM>
  </DATATYPES>
  <MEMORY_MAP>
    <MEMORY_SECTION NAME="data" START_ADDR="1000" LENGTH="0x80" COMMENT="a &amp; b" VOLATILE="y" ARTIFICIAL="n"/>
    <MEMORY_SECTION NAME="mirror" START_ADDR="2000" LENGTH="0x8">
      <BYTE_MAPPED SOURCE_ADDRESS="1000"/>
    </MEMORY_SECTION>
    <MEMORY_SECTION NAME="bits" START_ADDR="3000" LENGTH="0x8">
      <BIT_MAPPED SOURCE_ADDRESS="1004"/>
    </MEMORY_SECTION>
  </MEMORY_MAP>
  <REGISTER_VALUES><REGISTER_VALUE_RANGE REGISTER="example" VALUE="0x1000000000000001"
    START_ADDRESS="1000" LENGTH="0x80"/></REGISTER_VALUES>
  <CODE><CODE_BLOCK START="1000" END="1001"/></CODE>
  <DATA>
    <DEFINED_DATA ADDRESS="1020" DATATYPE="Box" DATATYPE_NAMESPACE="/one" SIZE="0x8">
      <DISPLAY_SETTING ENDIAN="big" ZERO_PAD="y"/><TYPEINFO_CMT>Box value</TYPEINFO_CMT>
    </DEFINED_DATA>
    <DEFINED_DATA ADDRESS="1028" DATATYPE="string" SIZE="4"/>
    <DEFINED_DATA ADDRESS="1030" DATATYPE="string" DATATYPE_NAMESPACE="/user" VALUE="ignored"/>
    <DEFINED_DATA ADDRESS="1040" DATATYPE="string" VALUE=""/>
  </DATA>
  <EQUATES><EQUATE_GROUP NAME="values">
    <EQUATE NAME="ONE" VALUE="0x1"><REGULAR_CMT>description</REGULAR_CMT></EQUATE>
  </EQUATE_GROUP></EQUATES>
  <PROPERTIES>
    <PROPERTY NAME="existing" ADDRESS="1002" TYPE="bookmarks" VALUE="v1"/>
    <PROPERTY NAME="present" ADDRESS="1002" TYPE="void"/>
    <PROPERTY NAME="empty" ADDRESS="1002" TYPE="string" VALUE=""/>
    <PROPERTY NAME="Options.large" TYPE="long" VALUE="-0x20000000000001"/>
    <PROPERTY NAME="Options.other" TYPE="opaque" VALUE="&lt;k &amp;amp; v&gt;"/>
  </PROPERTIES>
  <BOOKMARKS><BOOKMARK ADDRESS="1002"/><BOOKMARK ADDRESS="1002" TYPE="Warning" CATEGORY="x"/></BOOKMARKS>
  <PROGRAM_TREES><TREE NAME="Tree"><FOLDER NAME="folder"><FRAGMENT NAME="data">
    <ADDRESS_RANGE START="1000" END="107f"/>
  </FRAGMENT></FOLDER></TREE></PROGRAM_TREES>
  <RELOCATION_TABLE><RELOCATION ADDRESS="1010" TYPE="0x2" STATUS="UNKNOWN" VALUE="0x2"
    BYTES="00 03" SYMBOL_NAME="label"/></RELOCATION_TABLE>
  <SYMBOL_TABLE><SYMBOL ADDRESS="1010" NAME="label" MANGLED="old_name"/></SYMBOL_TABLE>
  <FUNCTIONS><FUNCTION ENTRY_POINT="1000" LIBRARY_FUNCTION="y">
    <RETURN_TYPE DATATYPE="word" SIZE="0x2"/><ADDRESS_RANGE START="1000" END="1001"/>
    <REGULAR_CMT/><REPEATABLE_CMT>line one&#10;line two</REPEATABLE_CMT>
    <STACK_FRAME PARAM_OFFSET="0x4">
      <STACK_VAR STACK_PTR_OFFSET="-0x4" NAME="local" DATATYPE="dword">
        <REGULAR_CMT>local note</REGULAR_CMT>
      </STACK_VAR>
    </STACK_FRAME>
    <REGISTER_VAR NAME="arg" REGISTER="r0" DATATYPE="byte"><REGULAR_CMT>arg note</REGULAR_CMT></REGISTER_VAR>
  </FUNCTION></FUNCTIONS>
  <MARKUP>
    <MEMORY_REFERENCE ADDRESS="1000" OPERAND_INDEX="0x0" TO_ADDRESS="1010" PRIMARY="y" USER_DEFINED="n"/>
    <MEMORY_REFERENCE ADDRESS="1000" OPERAND_INDEX="0x1" TO_ADDRESS="1010" BASE_ADDRESS="100f" PRIMARY="n"/>
    <STACK_REFERENCE ADDRESS="1000" STACK_PTR_OFFSET="-0x4"/>
    <EQUATE_REFERENCE ADDRESS="1001" NAME="ONE" VALUE="0x1"/>
    <EXT_LIBRARY_REFERENCE ADDRESS="1001" LIB_PROG_NAME="sample" LIB_LABEL="label"/>
    <MANUAL_OPERAND ADDRESS="1000" OPERAND_INDEX="0x1">a &lt; b</MANUAL_OPERAND>
    <MANUAL_INSTRUCTION ADDRESS="1001">display</MANUAL_INSTRUCTION>
  </MARKUP>
  <EXT_LIBRARY_TABLE><EXT_LIBRARY NAME="sample" PATH="unused"/></EXT_LIBRARY_TABLE>
</PROGRAM>"""


def check_records(sang, directory):
    xml = directory / 'records.xml'
    xml.write_text(RECORDS)
    project = json.loads(run(sang, 'import-xml', xml))
    assert project['data_types'][0]['children'][0]['children'][0]['text'] == 'var <T>'
    assert project['data_types'][1]['children'][0]['value'] == '0x1000000000000001'
    assert len(project['defined_data']) == 4
    assert project['defined_data'][0]['children'][1] == dict(kind='typeinfo_cmt', text='Box value')
    assert project['strings'] == [dict(address='0x1040', text='', utf16=False)]
    assert project['unresolved_strings'] == 1
    assert project['properties'] == [
        dict(name='present', address='0x1002', type='void'),
        dict(name='empty', address='0x1002', type='string', value=''),
        dict(name='Options.large', type='long', value='-0x20000000000001'),
        dict(name='Options.other', type='opaque', value='<k &amp; v>')]
    assert project['bookmarks'] == [
        dict(address='0x1002', type='Note', category='', description=''),
        dict(address='0x1002', type='Warning', category='x', description=''),
        dict(address='0x1002', type='Note', category='existing', description='v1')]
    f, = project['functions']
    assert f['library_function'] == 'y' and not f['import'] and not f['blocks']
    assert f['name'] == '' and 'prototype' not in f
    assert f['stack_frame']['children'][0]['stack_ptr_offset'] == '-0x4'
    assert f['register_vars'][0]['children'][0]['text'] == 'arg note'
    assert f['references'] == project['references'] and len(f['references']) == 2
    assert project['code_blocks'] == [dict(start='0x1000', end='0x1001')]
    assert project['labels'][0]['mangled'] == 'old_name' and 'primary' not in project['labels'][0]
    assert project['register_values'][0]['start_address'] == '0x1000'
    assert project['relocations'][0]['status'] == 'UNKNOWN'
    assert project['program_trees'][0]['children'][0]['kind'] == 'folder'
    assert project['equate_groups'][0]['children'][0]['value'] == '0x1'
    assert project['external_libraries'][0]['path'] == 'unused'
    assert project['regions'][1]['mapped_from'] == '0x1000'
    assert len(project['markup']) == 5 and project['markup'][3]['text'] == 'a < b'
    project['data_types'][0]['children'][0]['name'] = 'renamed'
    project['properties'][1]['value'] = 'changed & "quoted"'
    data, root = export(sang, directory, project)
    assert root.find('.//MEMBER').get('NAME') == 'renamed'
    assert root.find('.//PROPERTY[@NAME="empty"]').get('VALUE') == 'changed & "quoted"'
    assert root.find('PROCESSOR').get('LANGUAGE_PROVIDER') is None
    assert len(root.findall('.//MEMORY_REFERENCE')) == 2
    assert root.find('.//FUNCTION').get('NAME') is None
    assert root.find('.//TYPEINFO_CMT').text == 'Box value'
    xml.write_bytes(data)
    assert json.loads(run(sang, 'import-xml', xml)) == project

    # Packed programs expose operand and source separately, with signed offsets.
    refs = [dict(at='0x1000', to='0x1010', operand=i, source='ANALYSIS', primary=False, offset='-2')
            for i in (-1, 0, 1)]
    _, root = export(sang, directory, dict(bloodwork_project=1, functions=[], references=refs))
    rows = root.findall('.//MEMORY_REFERENCE')
    assert [r.get('OPERAND_INDEX') for r in rows] == [None, '0x0', '0x1']
    assert all(r.get('PRIMARY') == 'n' and r.get('USER_DEFINED') == 'n' and
               r.get('BASE_ADDRESS') == '1012' for r in rows)

    for before, after in [('END="1001"', 'END="0fff"'), ('START_ADDRESS="1000"', 'START_ADDRESS="io:1000"'),
                          ('DATATYPE="Box"', 'BAD="Box"'), ('<PROPERTIES>', '<PROPERTIES/><PROPERTIES>'),
                          ('ADDRESS="1028"', 'ADDRESS="ffffffffffffffff"'),
                          ('<PROPERTY NAME="empty"', '<PROPERTY BAD="empty"'),
                          ('<BYTE_MAPPED', '<BIT_MAPPED SOURCE_ADDRESS="1010"/><BYTE_MAPPED'),
                          ('<FOLDER NAME="folder">', '<FOLDER NAME="x">' * 40),
                          ('<STACK_FRAME ', '<STACK_FRAME/><STACK_FRAME ')]:
        assert before in RECORDS
        bad = RECORDS.replace(before, after)
        if after.startswith('<FOLDER'):
            bad = bad.replace('</FOLDER>', '</FOLDER>' * 40)
        xml.write_text(bad)
        result = subprocess.run([sang, 'import-xml', xml], capture_output=True, timeout=20)
        assert result.returncode == 1 and not result.stdout, (before, result)
    for fields in [
            dict(properties=[dict(name='numeric', value=1)]),
            dict(defined_data=[dict(address='0x123', size='0x1')]),
            dict(data_types=[dict(kind='enum><bad', name='x')]),
            dict(data_types=[dict(kind='enum', name='x', children=[dict(kind='member')])]),
            dict(markup=[dict(kind='memory_contents', file_name='unused')]),
            dict(comments=[dict(address='0x8', type='function', text='orphan')]),
            dict(code_blocks=[dict(start='0x12', end='0x10')]),
            dict(references=[dict(at='0x0', to='0x1', operand=-2)])]:
        path = directory / 'invalid.json'
        path.write_text(json.dumps(dict(bloodwork_project=1, functions=[], **fields)))
        result = subprocess.run([sang, 'export-xml', path], capture_output=True, timeout=20)
        assert result.returncode == 1 and not result.stdout, (fields, result)


def check_invalid(sang, directory):
    path = directory / "invalid.json"
    path.write_text('{"bloodwork_project":1,"functions":[{"name":"no address"}]}')
    result = subprocess.run([sang, "export-xml", path], capture_output=True, timeout=20)
    assert result.returncode != 0 and result.stdout == b"", result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exsanguinate", nargs="?", type=Path)
    parser.add_argument("--ghidra-fixture", type=Path,
                        help="write original.xml and ExportXmlCheck.java into a new directory")
    args = parser.parse_args()
    if args.ghidra_fixture:
        args.ghidra_fixture.mkdir()
        (args.ghidra_fixture / "source.bytes").write_bytes(bytes(range(36)))
        (args.ghidra_fixture / "original.xml").write_text(initialized_fixture(), encoding="utf-8")
        (args.ghidra_fixture / "ExportXmlCheck.java").write_text(GHIDRA_SCRIPT, encoding="utf-8")
    if args.exsanguinate is None:
        if args.ghidra_fixture is None:
            parser.error("supply a built exsanguinate or --ghidra-fixture")
        return
    sang = args.exsanguinate.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        check_round_trip(sang, directory)
        check_analyze_schema(sang, directory)
        check_qualified(sang, directory)
        check_invalid(sang, directory)
        check_records(sang, directory)
    print("Ghidra Program XML export and round trip passed")


if __name__ == "__main__":
    main()
