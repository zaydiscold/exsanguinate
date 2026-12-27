"""Exercise markup-table with Python's CSV reader, XML, and optionally fresh headless Ghidra data."""
import argparse
import base64
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import random
import subprocess
import tempfile

from export_xml_check import FIXTURE, RECORDS

HEADER = ['id', 'kind', 'address', 'type', 'category', 'text', 'revision']


def run(binary, *args, reject=False):
    p = subprocess.run([binary, *args], capture_output=True, timeout=45)
    if reject:
        assert p.returncode in (1, 2) and p.stderr and not p.stdout, (args, p)
        return p.stderr
    assert p.returncode == 0 and not p.stderr, (args, p.stderr)
    return p.stdout


def encode(rows, **options):
    output = io.StringIO(newline='')
    csv.writer(output, **options).writerows([HEADER, *rows])
    return output.getvalue().encode()


def revision(source, row_id):
    return sha256(f'{sha256(source).hexdigest()}/{row_id}'.encode()).hexdigest()


def export(binary, path):
    original = path.read_bytes()
    table = run(binary, 'markup-table', 'export', path)
    assert path.read_bytes() == original
    assert table == run(binary, 'markup-table', 'export', path)
    header, *rows = list(csv.reader(io.StringIO(table.decode(), newline=''), strict=True))
    assert header == HEADER
    expected = []
    for key, values in json.loads(original).items():
        if key not in ('comments', 'bookmarks'):
            continue
        kind = key[:-1]
        for i, row in enumerate(values, 1):
            row_id = f'{kind}-{i}'
            value = row['text'] if kind == 'comment' else row.get('description', '')
            expected.append([row_id, kind, row['address'], row.get('type', ''),
                             row.get('category', '') if kind == 'bookmark' else '',
                             value, revision(original, row_id)])
    assert rows == expected
    assert apply(binary, path, table) == original
    return rows


def apply(binary, path, table, reject=False):
    source = path.read_bytes()
    edits = path.with_suffix('.csv')
    edits.write_bytes(table)
    result = run(binary, 'markup-table', 'apply', path, edits, reject=reject)
    assert edits.read_bytes() == table and path.read_bytes() == source
    return result


def lossless(binary, work):
    path = work / 'notes.json'
    # Duplicated extension members and noncanonical spellings must survive an edit.
    src = br''' {
      "strings":[], "functions":[], "bloodwork_project":1,
      "opaque":1.00e+20, "opaque":{"text":"same","other":[null,false,{"n":-0}]},
      "bookmarks":[
       {"address":"0x10", "type":"Note","category":"a,\"b\"","description":"same"},
       {"address":"0x10", "type":"Note","category":"a,\"b\"","description":"same"},
       {"address":"0x20"  }
      ],
      "comm\u0065nts":[
       {"address":"0x10","type":"pre","text":"same","x":1,"x":2},
       {"address":"0x10","type":"pre","t\u0065xt"  :  "s\u0061me","x":1,"x":2},
       {"address":"0x0010","type":"EOL","text":"\ud83d\udc19,\r\n\"\t"},
       {"address":"0xffffffffffffffff","text":"=untouched","category":true}
      ],
      "labels":[{"address":"0x10","name":"same"}], "history":[{"text":"same"}]
    }
    '''
    path.write_bytes(src)
    rows = export(binary, path)
    assert len(rows) == 7
    reordered = encode(rows[::-1], quoting=csv.QUOTE_ALL, lineterminator='\n')
    assert apply(binary, path, b'\xef\xbb\xbf' + reordered[:-1]) == src
    rows[1][5] = ''
    rows[2][5] = 'added'
    rows[4][5] = '  μ, "quoted" 👋\nleft\r\nright\r\t\\  '
    edited = apply(binary, path, encode(rows[::-1]))
    expected = src.replace(b'"description":"same"},\n       {"address":"0x20"  }',
                           b'"description":""},\n       {"address":"0x20"  ,"description":"added"}')
    replacement = json.dumps(rows[4][5], ensure_ascii=False).replace(r'\r', r'\u000d').replace(r'\t', r'\u0009')
    expected = expected.replace(br'"s\u0061me"', replacement.encode())
    assert edited == expected
    after = work / 'edited.json'
    after.write_bytes(edited)
    assert [r[:6] for r in export(binary, after)] == [r[:6] for r in rows]
    assert base64.b64encode(edited) in run(binary, 'workbench', after)
    stale = encode(rows)
    for alternate in (edited, src + b' ', src.replace(b'1.00e+20', b'3.00e+20'),
                      src.replace(b'"same"', b'"other"')):
        after.write_bytes(alternate)
        assert b'stale' in apply(binary, after, stale, reject=True)

    # Include failures after valid edits to earlier rows. A late error must publish nothing.
    bad = [b'', stale + b'\n', stale + b'a,b,c,d,e,f,g\r', stale[:-3],
           stale.replace(b'id,kind', b'kind,id'), stale.replace(b'kind,', b'kind,extra,'),
           encode(rows[1:]), encode([*rows, rows[-1]]), encode([*rows, rows[-1][:-1]]),
           encode([*rows, [*rows[-1], 'extra']]), stale.replace(b'added', b'a"d'),
           stale.replace(b'added', b'"added"junk'), stale.replace(b'added', b'\xff'),
           stale + b'"unclosed', stale.replace(b'added', b'a\0d'),
           stale.replace(b'added', '\ufffe'.encode())]
    for column in (0, 1, 2, 3, 4, 6):
        changed = [r.copy() for r in rows]
        changed[-1][column] += 'x'
        bad.append(encode(changed))
    swapped = [r.copy() for r in rows]
    swapped[0][0], swapped[1][0] = swapped[1][0], swapped[0][0]
    bad.append(encode(swapped))
    bad.append(encode([*rows, ['comment-8', 'comment', '0x10', '', '', '', revision(src, 'comment-8')]]))
    for table in bad:
        apply(binary, path, table, reject=True)
    invalid = [b'{}', src + b'{}', src.replace(b'"functions":[]', b'"functions":null'),
               src.replace(b'"bloodwork_project":1', b'"bloodwork_project":2'),
               src.replace(b'"strings":[]', b'"comments":[],"strings":[]'),
               src.replace(b'"s\\u0061me"', b'"one","text":"two"'),
               src.replace(b'"0x20"', b'"0x20","address":"0x30"'),
               src.replace(b'"0x20"', b'"ram:20"'), src.replace(b'"=untouched"', b'false'),
               src.replace(b'"=untouched"', br'"\ud800"'), src.replace(b'"=untouched"', b'"\xff"')]
    for content in invalid:
        path.write_bytes(content)
        run(binary, 'markup-table', 'export', path, reject=True)
    for args in ([], ['apply', path], ['export', path, path], ['wrong', path]):
        run(binary, 'markup-table', *args, reject=True)
    path.write_bytes(b'{"functions":[],"strings":[],"bloodwork_project":1}')
    assert export(binary, path) == []
    apply(binary, path, stale, reject=True)
    print(f'Byte preservation, duplicate rows, no-op, workbench and {len(bad)} rejected CSVs passed')


def xml_roundtrip(binary, work):
    xml = work / 'sample.xml'
    xml.write_text(FIXTURE, encoding='utf-8')
    path = work / 'sample.json'
    path.write_bytes(run(binary, 'import-xml', xml))
    rows = export(binary, path)
    assert [r[3] for r in rows] == ['pre', 'function', 'function-repeatable', 'Note']
    expected = json.loads(path.read_bytes())
    for i, row in enumerate(rows):
        row[5] = f'updated {i}: "A,B" & <β>\r\n漢字\n🐙'
        if row[1] == 'comment':
            expected['comments'][i]['text'] = row[5]
        else:
            expected['bookmarks'][0]['description'] = row[5]
    edited = work / 'out.json'
    edited.write_bytes(apply(binary, path, encode(rows[::-1])))
    assert json.loads(edited.read_bytes()) == expected
    xml.write_bytes(run(binary, 'export-xml', edited))
    assert json.loads(run(binary, 'import-xml', xml)) == expected
    comparison = json.loads(run(binary, 'compare', path, edited))
    assert comparison['matched'][0]['annotations'] == 'changed'
    print('PROGRAM XML, function comments, bookmark description and comparison passed')


def legacy_bookmark(binary, work):
    xml = work / 'records.xml'
    xml.write_text(RECORDS, encoding='utf-8')
    path = work / 'records.json'
    path.write_bytes(run(binary, 'import-xml', xml))
    expected = json.loads(path.read_bytes())
    assert expected['properties'] and expected['program_trees'] and expected['data_types']
    rows = export(binary, path)
    marks = [row for row in rows if row[1] == 'bookmark']
    assert len(marks) == 3 and {r[2] for r in marks} == {'0x1002'}
    legacy, = [r for r in marks if r[4] == 'existing']
    assert legacy[5] == 'v1'
    legacy[5] = 'v2, reviewed'
    expected['bookmarks'][2]['description'] = legacy[5]
    edited = work / 'records-edited.json'
    edited.write_bytes(apply(binary, path, encode(rows)))
    assert json.loads(edited.read_bytes()) == expected
    xml.write_bytes(run(binary, 'export-xml', edited))
    assert json.loads(run(binary, 'import-xml', xml)) == expected
    print('Legacy bookmark property, same-address siblings, types and trees passed')


def shuffled(binary, work):
    rng = random.Random(203)
    path = work / 'bulk.json'
    alphabet = ' a,β"\\\t\r\n🙂'
    project = dict(bloodwork_project=1, functions=[], strings=[], comments=[], bookmarks=[])
    for i in range(512):
        s = ''.join(rng.choices(alphabet, k=i % 41))
        row = dict(address=hex(i % 4), extra=dict(key=i, text=s))
        if i % 2:
            project['comments'].append(dict(row, type='EOL', text=s))
        else:
            project['bookmarks'].append(dict(row, type='Note', category=s, description=s))
    project['comments'][0]['text'] = '長' * 65536
    path.write_text(json.dumps(project, ensure_ascii=True), encoding='utf-8')
    rows = export(binary, path)
    rng.shuffle(rows)
    for row in rows[::3]:
        kind, ordinal = row[0].split('-')
        row[5] = ''.join(rng.choices(alphabet, k=rng.randrange(80)))
        field = 'text' if kind == 'comment' else 'description'
        project[kind + 's'][int(ordinal) - 1][field] = row[5]
    assert json.loads(apply(binary, path, encode(rows))) == project
    print('512 shuffled rows with mixed Unicode and line endings passed')


def limits(binary, work):
    path = work / 'limits.json'
    project = dict(bloodwork_project=1, functions=[], strings=[], bookmarks=[dict(address='0x1')])
    source = json.dumps(project).encode().ljust(16 << 20)
    path.write_bytes(source)
    rows = export(binary, path)
    rows[0][5] = 'a'
    assert b'16 MiB' in apply(binary, path, encode(rows), reject=True)
    with path.open('ab') as file:
        file.write(b' ')
    run(binary, 'markup-table', 'export', path, reject=True)
    path.write_text(json.dumps(project))
    csv_file = work / 'oversized.csv'
    with csv_file.open('wb') as file:
        file.truncate((128 << 20) + 1)
    run(binary, 'markup-table', 'apply', path, csv_file, reject=True)
    csv_file.unlink()
    print('Project, output and CSV byte limits passed')


def many_duplicates(binary, work):
    path = work / 'duplicates.json'
    count = 100_000
    record = b'{"address":"0x100","type":"EOL","text":"abc"}'
    source = b'{"bloodwork_project":1,"functions":[],"strings":[],"comments":['
    source += b','.join([record] * count) + b']}'
    path.write_bytes(source)
    table = run(binary, 'markup-table', 'export', path)
    assert table.count(b'\r\n') == count + 1
    assert apply(binary, path, table) == source
    start = table.rindex(b'"abc"')
    updated = apply(binary, path, table[:start] + b'"last"' + table[start + 5:])
    assert updated == source[:-(len(record) + 2)] + record.replace(b'abc', b'last') + b']}'
    print('100,000 duplicate rows, byte identity and final-row edit passed')


def packed(binary, work):
    from gzf_annotations import fixture
    from gzf_write_check import reopen, verify_payload

    archive, _ = fixture(work)
    original = archive.read_bytes()
    path = work / 'original.json'
    path.write_bytes(run(binary, 'import-gzf', archive))
    rows = export(binary, path)
    replacements = {'second': 'révis', 'first': 'notes', 'message <one>': 'message <two>'}
    for row in rows:
        row[5] = replacements.get(row[5], row[5])
    edited = work / 'packed.json'
    edited.write_bytes(apply(binary, path, encode(rows[::-1])))
    output = work / 'edited.gzf'
    run(binary, 'export-gzf', archive, edited, output)
    assert original == archive.read_bytes()
    verify_payload(archive, output, replacements)
    project = json.loads(edited.read_bytes())
    assert json.loads(run(binary, 'import-gzf', output)) == project
    reopen(work, output, project)
    print('Fresh GZF, complete payload and headless Ghidra readback passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--ghidra', action='store_true')
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        lossless(binary, work)
        xml_roundtrip(binary, work)
        legacy_bookmark(binary, work)
        shuffled(binary, work)
        limits(binary, work)
        many_duplicates(binary, work)
        if args.ghidra:
            packed(binary, work)


if __name__ == '__main__':
    main()
