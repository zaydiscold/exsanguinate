"""Check native PROGRAM XML import and the offline workbench. Optional real exports follow the binary."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

# Shapes from Ghidra 12.0.3 XmlProgramExporter, with synthetic disjoint function bodies.
SAMPLE = """<?xml version="1.0" standalone="yes"?>
<?program_dtd version="1"?>
<!DOCTYPE PROGRAM [<!ELEMENT PROGRAM ANY>]>
<PROGRAM NAME="data.bin" EXE_FORMAT="Raw Binary" IMAGE_BASE="00001000">
  <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:windows" ENDIAN="little" />
  <MEMORY_MAP><MEMORY_SECTION NAME=".data" START_ADDR="00001000" LENGTH="0x30" PERMISSIONS="rw">
    <MEMORY_CONTENTS FILE_NAME="source.bytes" FILE_OFFSET="0x2" START_ADDR="00001020" LENGTH="0xc"/>
  </MEMORY_SECTION></MEMORY_MAP>
  <PROGRAM_ENTRY_POINTS><PROGRAM_ENTRY_POINT ADDRESS="00001000"/></PROGRAM_ENTRY_POINTS>
  <DATA>
    <DEFINED_DATA ADDRESS="00001020" DATATYPE="string" DATATYPE_NAMESPACE="/" SIZE="0x4"/>
    <DEFINED_DATA ADDRESS="00001024" DATATYPE="unicode" SIZE="0x8"/>
    <DEFINED_DATA ADDRESS="00001010" DATATYPE="string" SIZE="0x4"/>
  </DATA>
  <COMMENTS><COMMENT ADDRESS="00001000" TYPE="end-of-line">A&amp;B &lt;tag&gt; caf&#xE9;
line two</COMMENT></COMMENTS>
  <BOOKMARKS><BOOKMARK ADDRESS="00001005" TYPE="Note" CATEGORY="1 &amp; 2" DESCRIPTION="&lt;ok&gt;"/></BOOKMARKS>
  <SYMBOL_TABLE><SYMBOL ADDRESS="00001006" NAME="label_A&amp;B" NAMESPACE="pkg::sub" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
  <FUNCTIONS>
    <FUNCTION ENTRY_POINT="00001000" NAME="pkg::start" LIBRARY_FUNCTION="n">
      <ADDRESS_RANGE START="00001000" END="00001003"/>
      <ADDRESS_RANGE START="00001010" END="00001010"/>
      <REGULAR_CMT><![CDATA[<raw>]]></REGULAR_CMT>
      <TYPEINFO_CMT>int start(void)</TYPEINFO_CMT>
    </FUNCTION>
    <FUNCTION ENTRY_POINT="ram:00001004" NAME="empty"/>
  </FUNCTIONS>
  <MARKUP>
    <MEMORY_REFERENCE ADDRESS="00001003" TO_ADDRESS="00001020"/>
    <MEMORY_REFERENCE ADDRESS="00001005" TO_ADDRESS="00001000"/>
    <MEMORY_REFERENCE ADDRESS="00001010" TO_ADDRESS="00001024"/>
  </MARKUP>
</PROGRAM>"""


def check(binary, directory, exports):
    source = directory / 'source.xml'
    sidecar = directory / 'source.bytes'
    project = directory / 'project.json'
    sidecar.write_bytes(b'XXabc\0' + 'A🙂\0'.encode('utf-16-le'))
    source.write_text(SAMPLE)

    def load(*args):
        data = subprocess.check_output([binary, 'import-xml', *args])
        project.write_bytes(data)
        html = subprocess.check_output([binary, 'workbench', project])
        assert b"<div hidden id='payload'>" + base64.b64encode(data) + b'</div>' in html
        return json.loads(data)

    plain = load(source)
    assert plain['strings'] == [] and plain['unresolved_strings'] == 3
    assert [d['datatype'] for d in plain['defined_data']] == ['string', 'unicode', 'string']
    assert 'sidecar_sha256' not in plain
    without = directory / 'metadata.xml'
    without.write_bytes(subprocess.check_output([binary, 'export-xml', project]))
    assert b'MEMORY_CONTENTS' not in without.read_bytes()
    assert load(without) == plain
    p = load(source, sidecar)
    assert p['source'] == 'ghidra_xml' and p['bloodwork_project'] == 1
    assert p['entry'] == '0x1000' == p['image_base'] and p['entry_points'] == ['0x1000']
    assert p['regions'][0]['size'] == 48 and p['regions'][0]['writable']
    assert p['bookmarks'] == [dict(address='0x1005', type='Note', category='1 & 2', description='<ok>')]
    assert p['comments'] == [dict(address='0x1000', type='end-of-line', text='A&B <tag> café\nline two'),
                             dict(address='0x1000', type='function', text='<raw>')]
    assert p['labels'] == [dict(address='0x1006', name='label_A&B', namespace='pkg::sub',
                                type='global', source='USER_DEFINED', primary=True)]
    assert p['strings'] == [dict(address='0x1020', text='abc', utf16=False),
                            dict(address='0x1024', text='A🙂', utf16=True)]
    assert p['unresolved_strings'] == 1
    first, empty = p['functions']
    assert first['name'] == 'pkg::start' and first['prototype'] == 'int start(void)'
    assert first['ranges'] == [dict(start='0x1000', end='0x1004'), dict(start='0x1010', end='0x1011')]
    assert first['end'] == '0x1011' and first['blocks'] == [] and 'c' not in first
    assert len(p['references']) == 3 and first['references'] == p['references'][::2]
    assert first['references'][0] == dict(at='0x1003', to='0x1020', kind='memory')
    assert 'end' not in empty and empty['references'] == []
    returned = directory / 'returned.xml'
    returned.write_bytes(subprocess.check_output([binary, 'export-xml', project, sidecar]))
    assert load(returned, sidecar) == p
    sidecar.write_bytes(b'XXabc\0' + 'A🙂\0'.encode('utf-16-be'))
    bad = subprocess.run([binary, 'export-xml', project, sidecar], capture_output=True)
    assert bad.returncode == 1 and not bad.stdout
    source.write_text(SAMPLE.replace('SIZE="0x8"/>', 'SIZE="0x8"><DISPLAY_SETTINGS ENDIAN="big"/></DEFINED_DATA>'))
    assert load(source, sidecar)['strings'] == p['strings']
    source.write_text('<PROGRAM/>')
    assert load(source)['functions'] == []
    for before, after in [('ram:00001004', '0000:1004'), ('ram:00001004', 'io:1004'),
                          ('ram:00001004', '00001000'), ('END="00001010"', 'END="ffffffffffffffff"'),
                          ('START="00001010"', 'START="00001003"'), ('0x2"', '0x3"'),
                          ('source.bytes', '../source.bytes'), ('</PROGRAM>', '')]:
        assert before in SAMPLE
        source.write_text(SAMPLE.replace(before, after))
        result = subprocess.run([binary, 'import-xml', source, sidecar], capture_output=True)
        assert result.returncode == 1 and not result.stdout and result.stderr, (before, result)
    for xml in exports:
        path = Path(xml)
        side = path.with_suffix('.bytes')
        loaded = load(path, side) if side.exists() else load(path)
        root = ElementTree.parse(path).getroot()
        assert loaded['name'] == root.get('NAME', '')
        assert len(loaded['functions']) == len(root.findall('./FUNCTIONS/FUNCTION'))
        assert len(loaded['references']) == len(root.findall('./MARKUP/MEMORY_REFERENCE'))
        assert len(loaded['labels']) == len(root.findall('./SYMBOL_TABLE/SYMBOL'))
        properties = root.findall('./PROPERTIES/PROPERTY')
        old_notes = sum(r.get('TYPE', '').lower() == 'bookmarks' and 'ADDRESS' in r.attrib for r in properties)
        assert len(loaded['bookmarks']) == len(root.findall('./BOOKMARKS/BOOKMARK')) + old_notes
        assert len(loaded.get('properties', [])) == len(properties) - old_notes
        assert len(loaded.get('defined_data', [])) == len(root.findall('./DATA/DEFINED_DATA'))
        assert len(loaded.get('data_types', [])) == len(root.findall('./DATATYPES/*'))
        comments = root.findall('./COMMENTS/COMMENT')
        assert loaded['comments'][:len(comments)] == [
            dict(address=hex(int(c.attrib['ADDRESS'].removeprefix('ram:'), 16)),
                 type=c.attrib['TYPE'], text=c.text or '') for c in comments]
        print(path.name, len(loaded['functions']), 'functions,', len(loaded['comments']), 'comments')
    print('PROGRAM XML import and workbench payload checks passed')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        check(sys.argv[1], Path(tmp), sys.argv[2:])
