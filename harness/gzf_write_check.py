"""Write annotation edits, reconstruct every unpacked byte and reopen the result in Ghidra."""
import argparse
import base64
import copy
import json
from pathlib import Path
import subprocess
import tempfile

from gzf_annotations import bookmarks, decode, fixture, rows
from gzf_write_payload import annotations, verify_payload
from packed_archives_check import read
from slot import slot

HERE = Path(__file__).resolve().parent


def ghidra(work, archive, script, dest, marker):
    with slot('ghidra'):
        p = subprocess.run([
            'analyzeHeadless', work, 'Verify', '-import', archive, '-loader', 'GzfLoader',
            '-noanalysis', '-deleteProject', '-scriptPath', HERE / 'gzf_write_script',
            '-postScript', script, dest,
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
    if p.returncode or f'{script}> {marker}' not in p.stdout:
        raise SystemExit(f'Ghidra {script} failed\n{p.stdout[-3200:]}')


def reopen(work, archive, edited):
    oracle = archive.with_suffix('.tsv')
    ghidra(work, archive, 'SangGzfWriteCheck.java', oracle, 'GZF_EDITS_READ')
    actual = rows(oracle)
    assert base64.b64decode(actual['memory'][0][0], validate=True) == bytes(range(64))
    assert sorted((addr, typ, decode(text)) for addr, typ, text in actual['comment']) == sorted(
        (c['address'], c['type'], c['text']) for c in edited['comments'])
    assert sorted((addr, decode(typ), decode(cat), decode(desc))
                  for addr, typ, cat, desc in actual['bookmark']) == bookmarks(edited)


def project(binary, archive):
    return json.loads(subprocess.check_output([binary, 'import-gzf', archive], timeout=30))


def export(binary, source, content, dest, *, success=False):
    untouched = source.read_bytes()
    previous = dest.read_bytes() if dest.exists() else None
    edited = source.parent / 'edited.json'
    edited.write_text(content, encoding='utf-8')
    p = subprocess.run([binary, 'export-gzf', source, edited, dest], capture_output=True, timeout=30)
    assert not p.stdout
    if success:
        assert previous is None and p.returncode == 0 and dest.is_file(), p.stderr
    else:
        assert p.returncode in (1, 2) and p.stderr, p
        if previous is None:
            assert not dest.exists()
        else:
            assert dest.read_bytes() == previous
    assert source.read_bytes() == untouched
    return p.stderr.decode()


def replace(original, changes):
    edited = copy.deepcopy(original)
    for group, key in [('comments', 'text'), ('bookmarks', 'description')]:
        for row in edited[group]:
            row[key] = changes.get(row[key], row[key])
    return edited


def verify(binary, source, dest, edited, changes):
    content = json.dumps(edited, sort_keys=True, ensure_ascii=True)
    export(binary, source, content, dest, success=True)
    assert project(binary, dest) == edited
    size = verify_payload(source, dest, changes)
    reopen(source.parent, dest, edited)
    print(f'Ghidra reopened {dest.name}. Verified {len(edited["comments"])} comments, '
          f'{len(edited["bookmarks"])} bookmarks, both memory blocks and {size:,} unpacked bytes.')


def check(binary, work, source):
    original = project(binary, source)
    output = work / 'equal.gzf'
    changes = {'second': 'révis', 'first': 'notes', 'split tail': 'saved tail',
               'message <one>': 'message <two>'}
    edited = replace(original, changes)
    verify(binary, source, output, edited, changes)
    content = json.dumps(edited)
    export(binary, source, content, output)
    export(binary, source, content, source)
    bad = [json.dumps(original), content[:-1], '{"name":"duplicate",' + content[1:]]
    for change in (
        lambda p: p['comments'][0].update(text='text\0suffix'),
        lambda p: p['bookmarks'][1].update(description='message\0suffix'),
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
        export(binary, source, invalid, work / 'refused.gzf')
    print(f'Refused {len(bad)} unsupported projects and both overwrites.')


def resize(binary, work, source):
    dense = work / 'dense.gzf'
    ghidra(work, source, 'SangGzfWriteSeed.java', dense, 'GZF_DENSE_CREATED')
    original = project(binary, dense)
    pages = [leaf for name, leaf in annotations(read(dense)[1]) if name == 'Comments']
    assert len(pages) >= 2
    tight, roomy = pages[0], pages[-1]
    assert any(indirect for _, indirect, _ in tight.records())
    assert tight.free < tight.max_inline < roomy.free

    def post_text(leaf, index):
        # POST-only records in this fixture have five length words with a single non-null text.
        _, indirect, row = list(leaf.records())[index]
        assert not indirect and row[12:-8].startswith(b'row-')
        return row[12:-8].decode()

    earlier = post_text(tight, 1)
    later = post_text(tight, -1)
    wide = post_text(roomy, -1)
    # Fill the first page exactly. The larger replacement requires reclaiming
    # bytes from both an earlier key and another field on the same page.
    changes = {'second': 'révisé 🦉', 'first': '', earlier: 'a'}
    delta = sum(len(b.encode()) - len(a.encode()) for a, b in changes.items())
    assert delta < 0
    changes[later] = 'G' * (len(later.encode()) + tight.free - delta)
    changes[wide] = 'W' * (roomy.max_inline - 20)
    changes[''] = 'new description'
    changes['split tail'] = 'fin'
    changes['message <one>'] = 'M' * (roomy.max_inline - 16 - len('A & B'))
    changes['verify "two"'] = 'métadonnées 🦉'
    edited = replace(original, changes)
    output = work / 'resized.gzf'
    verify(binary, dense, output, edited, changes)
    pages_after = [leaf for name, leaf in annotations(read(output)[1]) if name == 'Comments']
    assert pages_after[0].free == 0
    inverse = {v: k for k, v in changes.items()}
    assert len(inverse) == len(changes) and replace(edited, inverse) == original
    verify(binary, output, work / 'restored.gzf', original, inverse)

    # Only one byte separates the three valid boundary cases from these failures.
    refused = work / 'refused.gzf'
    for field in (later, wide, 'message <one>'):
        too_large = dict(changes)
        too_large[field] += '!'
        error = export(binary, dense, json.dumps(replace(original, too_large)), refused)
        if field == later:
            assert f'{tight.free + 1} bytes of page space' in error, error
        else:
            assert f'row is {roomy.max_inline + 1} bytes' in error, error
    for group, key in [('comments', 'text'), ('bookmarks', 'description')]:
        altered = copy.deepcopy(edited)
        chained = next(row for row in altered[group] if len(row[key]) > roomy.max_inline)
        chained[key] = 'do not convert indirect records'
        error = export(binary, dense, json.dumps(altered), refused)
        assert 'indirect buffers' in error, error
    print(f'Accepted {roomy.max_inline:,}-byte inline records and exactly {tight.free} bytes of '
          'net page growth. Refused three one-byte overruns and both indirect edits.')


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
        resize(args.binary.resolve(), work, source)
