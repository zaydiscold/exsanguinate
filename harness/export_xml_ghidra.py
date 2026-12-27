"""Check Ghidra → native project → PROGRAM XML → fresh Ghidra on a local data sample."""
import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from slot import slot

HERE = Path(__file__).resolve().parent
ADDRESSES = {'IMAGE_BASE', 'START_ADDR', 'ADDRESS', 'ENTRY_POINT', 'START', 'END',
             'TO_ADDRESS', 'BASE_ADDRESS', 'START_ADDRESS'}
GROUPS = {'DATATYPES', 'MEMORY_MAP', 'REGISTER_VALUES', 'CODE', 'DATA', 'EQUATES', 'COMMENTS',
          'PROPERTIES', 'BOOKMARKS', 'PROGRAM_TREES', 'PROGRAM_ENTRY_POINTS', 'RELOCATION_TABLE',
          'SYMBOL_TABLE', 'FUNCTIONS', 'MARKUP', 'EXT_LIBRARY_TABLE'}


def run(label, command):
    timing = ['/usr/bin/time', '-l'] if sys.platform == 'darwin' else []
    start = time.perf_counter()
    proc = subprocess.run(timing + command, capture_output=True, timeout=180)
    elapsed = time.perf_counter() - start
    stats = re.search(rb'(\d+)\s+maximum resident set size', proc.stderr)
    peak = f', {int(stats[1]):,} bytes max RSS' if stats else ''
    print(f'{label} {elapsed:.4f} seconds{peak}', flush=True)
    if proc.returncode:
        raise RuntimeError((proc.stdout + proc.stderr).decode(errors='replace')[-4000:])
    return proc.stdout, proc.stderr


def ghidra(path, project, marker, *args):
    with slot('ghidra'):
        out, err = run(project, [
            'analyzeHeadless', path.parent, project, '-import', path, '-noanalysis', '-max-cpu', '1',
            '-deleteProject', '-scriptPath', HERE / 'export_xml_ghidra', *args,
        ])
    log = (out + err).decode(errors='replace')
    if f'XmlInterchange.java> {marker}' not in log or 'REPORT: Import succeeded' not in log:
        raise RuntimeError(log[-4000:])
    for line in log.splitlines():
        if line.startswith('ERROR'):
            print(line)
            if 'Unsupported operation for language x86:LE:64:default (FunctionPurgeAnalysisCmd)' not in line:
                raise RuntimeError(line)


def normalized(node, parent=None):
    attrs = dict(node.attrib)
    if node.tag == 'SYMBOL':
        attrs.setdefault('NAMESPACE', '')
    if node.tag == 'MEMORY_CONTENTS':
        for key in ('START_ADDR', 'LENGTH'):
            attrs.setdefault(key, parent.attrib[key])
    for key in ADDRESSES & attrs.keys():
        attrs[key] = int(attrs[key], 16)
    children = [normalized(c, node) for c in node if c.tag not in GROUPS or len(c)]
    return node.tag, attrs, (node.text or '') if not len(node) else '', children


def check(sang, work):
    sample = work / 'sample.bin'
    xml = work / 'source.xml'
    data = xml.with_suffix('.bytes')
    project = work / 'project.json'
    result = work / 'returned.xml'
    sample.write_bytes(bytes(32) + b'hello' + bytes(91))
    ghidra(sample, 'Seed', 'XML_SEEDED', '-loader', 'BinaryLoader', '-processor',
           'x86:LE:64:default', '-postScript', 'XmlInterchange.java', 'seed', xml)
    assert data.read_bytes() == sample.read_bytes()
    source = ET.parse(xml).getroot()
    print(source.find('INFO_SOURCE').attrib['TOOL'])
    ghidra(xml, 'Control', 'XML_VERIFIED', '-postScript', 'XmlInterchange.java', 'verify')
    project.write_bytes(run('Native import', [sang, 'import-xml', xml, data])[0])
    p = json.loads(project.read_bytes())
    assert {t['kind'] for t in p['data_types']} == {'structure', 'union', 'enum', 'type_def', 'function_def'}
    assert p['functions'][0]['return_type']['datatype'] == 'int' and 'stack_frame' in p['functions'][0]
    assert {c['type'] for c in p['comments']} == {
        'end-of-line', 'pre', 'post', 'plate', 'repeatable', 'function', 'function-repeatable'}
    assert p['strings'] == [{'address': '0x20', 'text': 'hello', 'utf16': False}]
    assert p['unresolved_strings'] == 0
    assert len(p['properties']) == len(source.findall('./PROPERTIES/PROPERTY'))
    result.write_bytes(run('Native export', [sang, 'export-xml', project, data])[0])
    after = ET.parse(result).getroot()
    assert normalized(after) == normalized(source), 'Normalized PROGRAM records changed'
    second = run('Native reimport', [sang, 'import-xml', result, data])[0]
    assert json.loads(second) == p, 'Native project changed'
    ghidra(result, 'Returned', 'XML_VERIFIED', '-postScript', 'XmlInterchange.java', 'verify')
    print('All nonempty sections matched. Both fresh Ghidra imports verified.')
    print(', '.join(f'{len(group)} {group.tag}' for group in source if group.tag in GROUPS and len(group)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exsanguinate', type=Path)
    binary = parser.parse_args().exsanguinate.resolve(strict=True)
    build = HERE.parent / 'build'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build, prefix='xml-judge-') as directory:
        check(binary, Path(directory))
