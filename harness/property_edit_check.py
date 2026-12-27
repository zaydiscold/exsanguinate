"""Exercise property transactions, with optional Ghidra export and fresh imports."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
KEY = 'Sample.caption'
TEXT = 'café <new> & "quoted"\nline 2'


def native(binary, *args, code=0):
    result = subprocess.run([binary, *args], capture_output=True, timeout=30)
    assert result.returncode == code, (args, result.returncode, result.stderr[-1500:])
    if code:
        assert result.stderr and not result.stdout, (args, result)
    return result.stdout


def local(binary, work):
    source = work / 'source.json'
    dest = work / 'edited.json'

    def props(*args, code=0):
        return native(binary, 'properties', *args, code=code)

    rows = [
        dict(name=KEY, type='STRING', value='original'),
        dict(name=KEY, address='0x00', type='String', value='zero'),
        dict(name=KEY, address='0x10', type='string', value=''),
        dict(name='wide', address='0xffffffffffffffff', type='long', value='0x20000000000001'),
        dict(name='flag', address='0x10', type='void'),
        dict(name='legacy', address='0x10'),
        dict(name='Sample.opaque', type='opaque', value='<k &amp; v>'),
        dict(name='Sample.odd', type='string'),
        dict(name='Sample.b', type='bool', value='y'),
        dict(name='Sample.i', type='int', value='1'),
        dict(name='Sample.d', type='date', value='-0x1'),
        dict(name='Sample.long', type='long', value='42'),
        dict(name='Sample.ratio', type='double', value='1.25'),
        dict(name='Sample.local', type='bool', address='0x1', value='n'),
        dict(name='no_category', type='string', value='v'),
    ]
    project = dict(bloodwork_project=1, functions=[], strings=[], properties=rows,
                   extras={'properties': rows[:1], 'number': 1.25},
                   program_trees=[dict(name='root')])
    raw = json.dumps(project, indent=2)
    raw = raw.replace('"number": 1.25', '"number": 1.25000000000000000001e+02')
    raw = raw.replace('"value":', '"val\\u0075e" : ').replace('"properties"', '"propert\\u0069es"')
    raw = (' \n' + raw + '\r\n').encode()
    source.write_bytes(raw)
    assert json.loads(props('list', source)) == rows
    for scope, name, i in [('global', KEY, 0), ('0', KEY, 1), ('ram:0X0010', KEY, 2),
                           ('FFFFFFFFFFFFFFFF', 'wide', 3), ('10', 'flag', 4),
                           ('0x10', 'legacy', 5), ('global', 'Sample.opaque', 6)]:
        assert json.loads(props('get', source, scope, name)) == rows[i]
    props('get', source, 'global', 'flag', code=1)
    props('set', source, dest, 'global', KEY, code=2)
    assert not dest.exists()
    assert not props('set', source, dest, 'global', KEY, '', 'ram:00', KEY, TEXT,
                     'global', 'Sample.long', '-9223372036854775808',
                     'global', 'Sample.b', 'N', 'global', 'Sample.i', '-2147483648')
    expected = raw.replace(b'"original"', b'""', 1).replace(b'"zero"', json.dumps(
        TEXT, ensure_ascii=False).encode()).replace(b'"42"', b'"-9223372036854775808"')
    expected = expected.replace(b'"y"', b'"N"').replace(b'"1"', b'"-2147483648"')
    assert dest.read_bytes() == expected and source.read_bytes() == raw
    assert dest.stat().st_mode & 0o077 == 0
    xml = ET.fromstring(native(binary, 'export-xml', dest))
    records = xml.findall('./PROPERTIES/PROPERTY')
    assert len(records) == len(rows)
    assert records[0].attrib == dict(NAME=KEY, TYPE='STRING', VALUE='')
    assert records[1].attrib == dict(NAME=KEY, ADDRESS='0', TYPE='String', VALUE=TEXT)
    assert records[4].get('VALUE') is None and records[5].get('TYPE') is None
    assert records[6].get('VALUE') == rows[6]['value']
    assert records[3].get('VALUE') == rows[3]['value']

    # Exclusive publication also protects a symlink, an existing file and the input itself.
    symlink = work / 'alias'
    symlink.symlink_to(dest)
    names = set(work.iterdir())
    for path in [symlink, dest, source]:
        props('set', source, path, 'global', KEY, 'do not overwrite', code=2)
    assert set(work.iterdir()) == names and symlink.is_symlink()
    assert source.read_bytes() == raw and dest.read_bytes() == expected
    dest.unlink()
    props('set', source, symlink, 'global', KEY, 'dangling', code=2)
    assert symlink.is_symlink() and not dest.exists()
    symlink.unlink()

    writers = [subprocess.Popen([binary, 'properties', 'set', source, dest, 'global', KEY, value],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
               for value in ['first', 'second']]
    for writer in writers:
        stdout, stderr = writer.communicate(timeout=30)
        assert not stdout and bool(stderr) == bool(writer.returncode)
    codes = [writer.returncode for writer in writers]
    assert sorted(codes) == [0, 2]
    winner = [b'"first"', b'"second"'][codes.index(0)]
    assert dest.read_bytes() == raw.replace(b'"original"', winner, 1)
    dest.unlink()

    bad = [
        ('global', 'missing', 'x'), ('0', KEY, 'duplicate'), ('10', 'legacy', 'true'),
        ('10', 'flag', 'false'), ('global', 'Sample.opaque', 'x'), ('global', 'Sample.odd', ''),
        ('global', 'Sample.ratio', '2.5'), ('1', 'Sample.local', 'true'),
        ('global', 'no_category', 'x'), ('overlay:0', KEY, 'x'), ('+', KEY, 'x'),
        ('0x10000000000000000', KEY, 'x'), ('global', KEY, '\x01'), ('global', KEY, '\uffff'),
        ('global', 'Sample.b', 'yes'), ('global', 'Sample.d', '1.0'),
    ]
    bad += [('global', 'Sample.i', n) for n in
            ('2147483648', '-2147483649', '0x80000000', '0X7fff', '-', '0x', '12a', ' 1', '3e4', '+1')]
    bad += [('global', 'Sample.long', n) for n in
            ('9223372036854775808', '-9223372036854775809', '0xffffffffffffffff', '0x10000000000000000')]
    for item in bad:
        props('set', source, dest, '0x000', KEY, 'valid first', *item, code=1)
        assert not dest.exists() and source.read_bytes() == raw, item

    bad_rows = [dict(rows[1], address='ram:0'), rows[0], dict(rows[1], address='a', type='int'),
                dict(rows[0], address='global'), dict(rows[0], value=1), dict(rows[0], address=None),
                dict(rows[0], address=''), dict(rows[0], unknown='?'), dict(rows[0], name='')]
    invalid = [json.dumps(dict(project, properties=rows + [entry])) for entry in bad_rows]
    invalid += ['{}', '[]', raw.decode() + '{}', '{"bloodwork_project":1,"properties":[]}',
                '{"bloodwork_project":1,"functions":[],"properties":null}',
                '{"bloodwork_project":2,"functions":[]}', '{"bloodwork_project":1,"functions":{}}',
                raw.decode().replace('"original"', '"v","value":"other"', 1),
                raw.decode().replace('"original"', '"\\ud800"', 1),
                raw.decode().replace('"functions":', '"properties":[],"functions":', 1)]
    for item in invalid:
        source.write_text(item)
        props('list', source, code=1)
        props('set', source, dest, 'global', KEY, 'x', code=1)
        assert not dest.exists() and source.read_text() == item.replace('\r\n', '\n')
    source.write_text('{"bloodwork_project":1,"functions":[]}')
    assert json.loads(props('list', source)) == []
    props('get', source, '0', KEY, code=1)
    assert set(work.iterdir()) == {source}
    print(f'Properties passed scope, token fidelity, XML and no-clobber checks, '
          f'{len(bad)} failed transactions and {len(invalid)} invalid projects.')


def ghidra(path, mode, *extra):
    load = ['-loader', 'BinaryLoader', '-processor', 'x86:LE:32:default'] if mode == 'seed' else []
    cmd = [sys.executable, '-I', HERE / 'slot.py', 'ghidra', '--', 'analyzeHeadless',
           path.parent, f'Property{mode}', '-import', path, *load, '-noanalysis', '-max-cpu', '1',
           '-scriptPath', HERE / 'property_edit_ghidra', '-postScript', 'PropertyEditCheck.java',
           mode, *extra, '-deleteProject']
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    log = result.stdout
    assert (result.returncode == 0 and f'PropertyEditCheck.java> PROPERTY_OK {mode}' in log
            and 'REPORT: Import succeeded' in log and '\nERROR ' not in log), log[-5000:]


def headless(binary, work):
    sample = work / 'sample.bin'
    source = work / 'input.xml'
    side = work / 'input.bytes'
    before = work / 'before.json'
    after = work / 'after.json'
    returned = work / 'returned.xml'
    sample.write_bytes(bytes(range(64)))
    ghidra(sample, 'seed', source)
    ghidra(source, 'control')
    original = native(binary, 'import-xml', source, side)
    before.write_bytes(original)
    project = json.loads(original)
    edits = [('0', KEY, TEXT), ('global', KEY, 'edited option'), ('11', 'count', '-0x80000000'),
             ('12', 'wide', '-0x8000000000000000'), ('global', 'Sample.enabled', 'false'),
             ('global', 'Sample.nested.limit', '2147483647'), ('global', 'Sample.large', '9223372036854775807'),
             ('global', 'Sample.time', '1700000000123')]
    native(binary, 'properties', 'set', before, after, *(s for triple in edits for s in triple))
    for scope, name, value in edits:
        where = None if scope == 'global' else hex(int(scope, 16))
        row, = [r for r in project['properties'] if r['name'] == name and r.get('address') == where]
        row['value'] = value
    assert before.read_bytes() == original and json.loads(after.read_bytes()) == project
    returned.write_bytes(native(binary, 'export-xml', after, side))
    assert json.loads(native(binary, 'import-xml', returned, side)) == project
    assert side.read_bytes() == sample.read_bytes()
    ghidra(returned, 'edited')
    print(f"{project['info_source']['tool']} verified the source and {len(edits)} edits "
          f"across {len(project['properties'])} properties with fresh imports.")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--ghidra', action='store_true')
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    build = HERE.parent / 'build'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build, prefix='property-') as directory:
        local(binary, Path(directory))
        if args.ghidra:
            headless(binary, Path(directory))
