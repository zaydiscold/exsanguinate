"""Exercise native tree edits, XML interchange and the generated workbench."""
import argparse
import copy
import json
from pathlib import Path
import re
import subprocess
import tempfile

from slot import slot

HERE = Path(__file__).resolve().parent
STAGING = 'Staging & café'
XML = """<?xml version="1.0" encoding="UTF-8"?>
<?program_dtd version="1"?>
<PROGRAM NAME="tree-fixture" EXE_FORMAT="Raw Binary" IMAGE_BASE="00001000">
  <PROCESSOR NAME="x86" ENDIAN="little" ADDRESS_MODEL="64-bit"
    LANGUAGE_PROVIDER="x86:LE:64:default:gcc"/>
  <MEMORY_MAP><MEMORY_SECTION NAME="data" START_ADDR="00001000" LENGTH="0x20"
    PERMISSIONS="rw"><MEMORY_CONTENTS FILE_NAME="source.bytes" FILE_OFFSET="0x0" START_ADDR="00001000" LENGTH="0x20"/></MEMORY_SECTION></MEMORY_MAP>
  <COMMENTS><COMMENT ADDRESS="00001001" TYPE="end-of-line">Keep this comment</COMMENT></COMMENTS>
  <PROGRAM_TREES>
    <TREE NAME="Layout">
      <FOLDER NAME="Code/Hot~">
        <FRAGMENT NAME="Split">
          <ADDRESS_RANGE START="00001000" END="00001002"/>
          <ADDRESS_RANGE START="00001010" END="00001013"/>
        </FRAGMENT>
        <FOLDER NAME="Nested">
          <FRAGMENT NAME="Tail"><ADDRESS_RANGE START="00001014" END="0000101f"/></FRAGMENT>
        </FOLDER>
      </FOLDER>
      <FOLDER NAME="Archive">
        <FRAGMENT NAME="Middle"><ADDRESS_RANGE START="00001003" END="0000100f"/></FRAGMENT>
      </FOLDER>
    </TREE>
    <TREE NAME="Reference">
      <FRAGMENT NAME="Archive"><ADDRESS_RANGE START="00001000" END="0000101f"/></FRAGMENT>
    </TREE>
  </PROGRAM_TREES>
</PROGRAM>
"""


def run(binary, *args):
    proc = subprocess.run([binary, *args], capture_output=True, timeout=30)
    assert proc.returncode == 0, (args, proc.stderr.decode(errors='replace'))
    return proc.stdout


def reject(binary, project, status, error, *edit):
    before = project.read_bytes()
    proc = subprocess.run([binary, 'tree', edit[0], project, *edit[1:]], capture_output=True, timeout=30)
    assert proc.returncode == status and error.encode() in proc.stderr, (edit, proc.returncode, proc.stderr)
    assert not proc.stdout and project.read_bytes() == before, edit


def ghidra(headless, source, work, mode):
    with slot('ghidra'):
        proc = subprocess.run([
            headless, work, f'Tree{mode}', '-import', source, '-noanalysis', '-max-cpu', '1',
            '-deleteProject', '-scriptPath', HERE / 'tree_edit_ghidra',
            '-postScript', 'TreeEditCheck.java', mode,
        ], capture_output=True, timeout=120)
    log = (proc.stdout + proc.stderr).decode(errors='replace')
    assert proc.returncode == 0 and 'REPORT: Import succeeded' in log, log[-6000:]
    assert f'TREE_EDIT_VERIFIED {mode}' in log, log[-6000:]
    state = re.search(r'TREE_EDIT_STATE (.+?) \(GhidraScript\)', log)
    assert state, log[-6000:]
    return state[1]


def check(binary, work, headless, workbench):
    xml = work / 'source.xml'
    xml.write_text(XML, encoding='utf-8')
    data = xml.with_suffix('.bytes')
    data.write_bytes(bytes(range(32)))
    project = work / 'project.json'
    original = run(binary, 'import-xml', xml, data)
    project.write_bytes(original)
    base = json.loads(original)
    assert json.loads(run(binary, 'tree', 'list', project)) == base['program_trees']

    for verb, err, *args in (
        ('rename', 'NameConflict', '/Layout/Code~1Hot~0/Split', 'Middle'),
        ('mkdir', 'NameConflict', '/Layout/Archive', 'Nested'),
        ('mkdir', 'NameConflict', '/Layout/Archive', base['name']),
        ('rename', 'RootEdit', '/Layout', 'Changed'),
        ('move', 'RootEdit', '/Layout', '/Layout/Archive'),
        ('move', 'Cycle', '/Layout/Code~1Hot~0', '/Layout/Code~1Hot~0/Nested'),
        ('move', 'Cycle', '/Layout/Code~1Hot~0', '/Layout/Code~1Hot~0'),
        ('move', 'CrossTree', '/Layout/Code~1Hot~0/Split', '/Reference'),
        ('move', 'FragmentDestination', '/Layout/Archive', '/Layout/Code~1Hot~0/Split'),
        ('mkdir', 'FragmentDestination', '/Layout/Archive/Middle', 'Empty'),
        ('rename', 'MissingPath', '/Layout/Code~1Hot~0/Missing', 'Changed'),
        ('rename', 'InvalidPath', '/Layout/Code~1Hot~2', 'Changed'),
        ('rename', 'InvalidPath', '/Layout//Archive', 'Changed'),
        ('rename', 'InvalidPath', 'Layout/Archive', 'Changed'),
        ('rename', 'InvalidName', '/Layout/Archive', '   '),
        ('rename', 'InvalidName', '/Layout/Archive', '\x01'),
    ):
        reject(binary, project, 1, err, verb, *args)
    reject(binary, project, 2, 'usage', 'move', '/Layout/Archive')
    assert run(binary, 'tree', 'move', project, '/Layout/Archive', '/Layout') == original
    assert run(binary, 'tree', 'rename', project, '/Layout/Archive', 'Archive') == original

    expected = copy.deepcopy(base)
    layout = expected['program_trees'][0]
    code, archive = layout['children']
    split, nested = code.pop('children')
    code['name'] = 'Code renamed'
    split['name'] = 'Sparse'
    archive['children'].extend([{'kind': 'folder', 'name': STAGING, 'children': [split]}, nested])
    current = project
    for i, (verb, *args) in enumerate((
        ('rename', '/Layout/Code~1Hot~0', 'Code renamed'),
        ('rename', '/Layout/Code renamed/Split', 'Sparse'),
        ('mkdir', '/Layout/Archive', STAGING),
        ('move', '/Layout/Code renamed/Sparse', f'/Layout/Archive/{STAGING}'),
        ('move', '/Layout/Code renamed/Nested', '/Layout/Archive'),
    )):
        result = run(binary, 'tree', verb, current, *args)
        updated = work / f'edit-{i}.json'
        updated.write_bytes(result)
        current = updated
    assert json.loads(result) == expected
    assert project.read_bytes() == original

    returned = work / 'returned.xml'
    returned.write_bytes(run(binary, 'export-xml', current, data))
    assert json.loads(run(binary, 'import-xml', returned, data)) == expected
    if headless:
        state = ghidra(headless, xml, work, 'api')
        assert state == ghidra(headless, returned, work, 'import')
        print('Ghidra API edit and fresh edited XML import have the same hierarchy and inclusive ranges')
        print(state)
        collision = work / 'block-name.xml'
        exported = returned.read_text(encoding='utf-8')
        modified = exported.replace('<MEMORY_SECTION NAME="data"', '<MEMORY_SECTION NAME="Sparse"')
        assert modified != exported
        collision.write_text(modified, encoding='utf-8')
        print(ghidra(headless, collision, work, 'block-name'))

    extension = work / 'extension.json'
    opaque = b'{"large":18446744073709551617, "scaled":1.5000e+09, "escaped":"\\u0061"}'
    extension.write_bytes(original.rstrip()[:-1] + b',"extension":' + opaque + b'}')
    assert opaque in run(binary, 'tree', 'rename', extension, '/Layout/Archive', 'New archive')

    old = work / 'old.json'
    old.write_bytes(b'{"bloodwork_project":1,"functions":[],"strings":[]}')
    assert json.loads(run(binary, 'tree', 'list', old)) == []
    reject(binary, old, 1, 'MissingPath', 'mkdir', '/Layout', 'Folder')
    old.write_text(json.dumps({'bloodwork_project': 1, 'functions': [], 'strings': [],
                              'program_trees': [{'name': 'Empty'}]}), encoding='utf-8')
    empty_edit = json.loads(run(binary, 'tree', 'mkdir', old, '/Empty', 'Folder'))
    assert empty_edit['program_trees'] == [{'name': 'Empty', 'children': [{'kind': 'folder', 'name': 'Folder'}]}]

    bad = work / 'bad.json'
    shared = copy.deepcopy(base)
    tree = shared['program_trees'][0]
    tree['children'][1]['children'].append(tree['children'][0]['children'][0])
    bad.write_text(json.dumps(shared), encoding='utf-8')
    assert json.loads(run(binary, 'tree', 'list', bad)) == shared['program_trees']
    reject(binary, bad, 1, 'SharedGroup', 'rename', '/Layout/Code~1Hot~0/Split', 'Sparse')
    overlap = original.replace(b'"start":"0x1003"', b'"start":"0x1002"')
    assert overlap != original
    bad.write_bytes(overlap)
    reject(binary, bad, 1, 'RangeConflict', 'rename', '/Layout/Archive', 'Try overlap')
    bad.write_bytes(original.rstrip()[:-1] + b',"program_trees":[]}')
    reject(binary, bad, 1, 'InvalidProject', 'list')
    bad.write_bytes(original.replace(b'"end":"0x1002"', b'"end":"0x0"'))
    reject(binary, bad, 1, 'InvalidProject', 'list')

    deep = copy.deepcopy(base)
    chain = {'kind': 'folder', 'name': 'deep-0'}
    deep['program_trees'][0]['children'].append(chain)
    names = [chain['name']]
    for i in range(1, 30):
        child = {'kind': 'folder', 'name': f'deep-{i}'}
        chain['children'] = [child]
        chain = child
        names.append(child['name'])
    bad.write_text(json.dumps(deep), encoding='utf-8')
    deep_path = '/Layout/' + '/'.join(names)
    reject(binary, bad, 1, 'TooLarge', 'mkdir', deep_path, 'Too deep')
    reject(binary, bad, 1, 'TooLarge', 'move', '/Layout/Code~1Hot~0/Nested', deep_path)
    print('Native edits, unchanged inputs, disjoint ranges, project fields and XML round trip verified')

    html = work / 'workbench.html'
    html.write_bytes(run(binary, 'workbench', current))
    if workbench:
        subprocess.run(['node', HERE / 'tree_edit_workbench.mjs', html, current], check=True, timeout=45)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exsanguinate', type=Path)
    parser.add_argument('--headless', metavar='ANALYZE_HEADLESS', help='run the Ghidra comparison')
    parser.add_argument('--workbench', action='store_true', help='check the generated page in offline Chromium')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='exsanguinate-tree-check-') as directory:
        check(args.exsanguinate.resolve(strict=True), Path(directory), args.headless, args.workbench)
