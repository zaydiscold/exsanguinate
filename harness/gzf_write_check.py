"""Write a copy of an edited GZF, reopen it in Ghidra and check the entire unpacked payload."""
import argparse
import base64
import copy
import json
from pathlib import Path
import subprocess
import tempfile

from gzf_annotations import bookmarks, decode, fixture, rows
from packed_archives_check import read
from slot import slot

HERE = Path(__file__).resolve().parent


def reopen(work, archive, edited):
    oracle = work / 'readback.tsv'
    with slot('ghidra'):
        p = subprocess.run([
            'analyzeHeadless', work, 'Verify', '-import', archive, '-loader', 'GzfLoader',
            '-noanalysis', '-deleteProject', '-scriptPath', HERE / 'gzf_write_script',
            '-postScript', 'SangGzfWriteCheck.java', oracle,
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
    if p.returncode or 'SangGzfWriteCheck.java> GZF_EDITS_READ' not in p.stdout:
        raise SystemExit(f'Ghidra readback failed\n{p.stdout[-3200:]}')
    actual = rows(oracle)
    assert base64.b64decode(actual['memory'][0][0], validate=True) == bytes(range(64))
    assert sorted((typ, decode(text)) for typ, text in actual['comment']) == sorted(
        (c['type'], c['text']) for c in edited['comments'])
    assert sorted((addr, decode(typ), decode(cat), decode(desc))
                  for addr, typ, cat, desc in actual['bookmark']) == bookmarks(edited)


def verify_payload(source, dest, replacements):
    header, before = read(source)
    new_header, after = read(dest)
    assert header == new_header and len(before) == len(after)
    expected = bytearray(before)
    for a, b in replacements.items():
        old, new = a.encode(), b.encode()
        assert len(old) == len(new)
        # Ghidra can retain old text in comment history. Only the current field changes.
        positions = []
        at = before.find(old)
        while at != -1:
            if after[at:at + len(new)] == new:
                positions.append(at)
            at = before.find(old, at + 1)
        assert len(positions) == 1, (a, positions)
        pos = positions[0]
        expected[pos:pos + len(old)] = new
    assert bytes(expected) == after
    return len(after)


def check(binary, work, source):
    untouched = source.read_bytes()
    edited_file = work / 'edited.json'
    output = work / 'new.gzf'

    def project(archive):
        return json.loads(subprocess.check_output([binary, 'import-gzf', archive], timeout=30))

    def export(content, dest, success=False):
        edited_file.write_text(content, encoding='utf-8')
        p = subprocess.run([binary, 'export-gzf', source, edited_file, dest], capture_output=True, timeout=30)
        assert not p.stdout
        if success:
            assert p.returncode == 0 and dest.is_file(), p.stderr
        else:
            assert p.returncode in (1, 2) and p.stderr, p
        assert source.read_bytes() == untouched

    original = project(source)
    edited = copy.deepcopy(original)
    replacements = {'second': 'révis', 'first': 'notes', 'split tail': 'saved tail',
                    'message <one>': 'message <two>'}
    for row in edited['comments']:
        row['text'] = replacements[row['text']]
    for row in edited['bookmarks']:
        row['description'] = replacements.get(row['description'], row['description'])
    # Change JSON key order and Unicode escaping independently of the payload.
    content = json.dumps(edited, sort_keys=True, ensure_ascii=True)
    export(content, output, True)
    assert project(output) == edited
    size = verify_payload(source, output, replacements)
    reopen(work, output, edited)

    previous = output.read_bytes()
    export(content, output)
    assert output.read_bytes() == previous
    export(content, source)
    refused = work / 'refused.gzf'
    bad = [json.dumps(original), content[:-1], '{"name":"duplicate",' + content[1:]]
    for change in (
        lambda p: p['comments'][0].update(text='extra bytes'),
        lambda p: p['bookmarks'][1].update(description='short'),
        lambda p: p['comments'].pop(),
        lambda p: p['bookmarks'].append(p['bookmarks'][0]),
        lambda p: p['comments'][0].update(address='0x42'),
        lambda p: p['bookmarks'][1].update(category='Move'),
        lambda p: p['functions'][0].update(name='other'),
        lambda p: p['references'][0].update(to='0x42'),
        lambda p: p['memory'][0].update(size=128),
    ):
        modified = copy.deepcopy(edited)
        change(modified)
        bad.append(json.dumps(modified))
    for invalid in bad:
        export(invalid, refused)
        assert not refused.exists()
    print(f'Ghidra reopened two edited comments and two edited bookmarks. '
          f'All 64 initialized bytes and the uninitialized block survived. '
          f'Validated all {size:,} unpacked bytes. Refused {len(bad)} unsupported projects and both overwrites.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    build = HERE.parent / 'build'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build, prefix='gzf-write-') as folder:
        work = Path(folder)
        source, _ = fixture(work)
        check(args.binary.resolve(), work, source)
