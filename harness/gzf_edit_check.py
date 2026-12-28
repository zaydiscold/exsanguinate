"""Exercise opt-in comment table changes on fresh Ghidra packed programs."""
import argparse
import base64
import copy
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

from gzf_annotations import bookmarks, decode, fixture, rows
from gzf_write_check import ghidra, project
from gzf_write_payload import Leaf, u32
from packed_archives_check import read
from slot import slot

HERE = Path(__file__).resolve().parent
TYPES = ('EOL', 'PRE', 'POST', 'PLATE', 'REPEATABLE')
NONE = 0xffffffff


def comment(program, block, delta, kind, text):
    region = program['memory'][block]
    key = int(region['start_key'], 16) + delta
    address = int(region['start'], 16) + delta
    return dict(address_key=f'0x{key:016x}', address=hex(address), type=kind, text=text)


def ordered(values):
    return sorted(values, key=lambda c: (c['address_key'], TYPES.index(c['type'])))


def write(binary, source, dest, edited, *, refused=False, flag='--edit-comments'):
    original = source.read_bytes()
    previous = dest.read_bytes() if dest.exists() else None
    request = source.parent / 'edit.json'
    request.write_text(json.dumps(edited, sort_keys=True), encoding='utf-8')
    args = [binary, 'export-gzf', source, request, dest]
    if flag:
        args.append(flag)
    result = subprocess.run(args, capture_output=True, timeout=60)
    assert source.read_bytes() == original and not result.stdout
    if refused:
        assert result.returncode in (1, 2) and result.stderr, result
        assert (dest.read_bytes() if dest.exists() else None) == previous
    else:
        assert previous is None and result.returncode == 0, result.stderr
        assert project(binary, dest) == edited


def reopen(archive, edited):
    oracle = archive.with_suffix('.tsv')
    original = archive.read_bytes()
    count = len({item['address_key'] for item in edited['comments']})
    with slot('ghidra'):
        p = subprocess.run([
            'analyzeHeadless', archive.parent, 'EditCheck', '-import', archive, '-loader', 'GzfLoader',
            '-noanalysis', '-deleteProject', '-scriptPath',
            f'{HERE / "gzf_write_script"};{HERE / "gzf_edit_script"}',
            '-postScript', 'SangGzfWriteCheck.java', oracle,
            '-postScript', 'SangGzfEditCheck.java', str(count),
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
    if p.returncode or 'SangGzfWriteCheck.java> GZF_EDITS_READ' not in p.stdout or \
            'SangGzfEditCheck.java> GZF_TREE_CONSISTENT' not in p.stdout:
        raise SystemExit(f'Ghidra reopen failed\n{p.stdout[-4000:]}')
    assert archive.read_bytes() == original
    actual = rows(oracle)
    assert base64.b64decode(actual['memory'][0][0], validate=True) == bytes(range(64))
    assert sorted((addr, kind, decode(text)) for addr, kind, text in actual['comment']) == sorted(
        (c['address'], c['type'], c['text']) for c in edited['comments'])
    assert sorted((addr, decode(kind), decode(cat), decode(text))
                  for addr, kind, cat, text in actual['bookmark']) == bookmarks(edited)
    print(f'{archive.name}: Ghidra verified {count} rows, {len(edited["comments"])} comments, '
          f'{len(edited["bookmarks"])} bookmarks, memory, database consistency and a subsequent edit.')


def u64(data, offset):
    return struct.unpack_from('>Q', data, offset)[0]


def layout(payload):
    """Locate catalog fields and walk this fixture's tree independently of Blood."""
    size = u32(payload, 20)

    def page(index):
        at = (index + 1) * size
        assert payload[at] == 0 and u32(payload, at + 1) == index
        return Leaf(at + 5, payload[at + 5:at + size])

    catalog = page(u32(payload, size + 11))
    meta, = [catalog.base + u32(catalog.page, slot) for slot, _, row in catalog.records()
             if row[4:4 + u32(row, 0)] == b'Comments']
    tail = meta + 21
    for _ in range(2):
        tail += 4 + u32(payload, tail)
    assert u32(payload, tail) == NONE
    root = u32(payload, meta + 16)
    owned, records, indirect = set(), {}, set()

    def claim(index):
        assert index not in owned
        owned.add(index)
        return page(index)

    children = []
    if root != NONE:
        node = page(root)
        if node.page[0] == 0:
            claim(root)
            assert node.count >= 2
            for i in range(node.count):
                child = u32(node.page, 13 + 12 * i)
                assert u64(node.page, 5 + 12 * i) == u64(page(child).page, 13)
                children.append(child)
        else:
            children.append(root)
    for i, child in enumerate(children):
        leaf = claim(child)
        assert leaf.page[0] == 1 and leaf.count and leaf.free >= 0
        assert u32(leaf.page, 5) == (children[i - 1] if i else NONE)
        assert u32(leaf.page, 9) == (children[i + 1] if i + 1 < len(children) else NONE)
        for slot, flag, row in leaf.records():
            key = u64(leaf.page, slot - 8)
            assert flag in (0, 1) and key not in records
            if flag:
                assert len(row) == 4
                overflow = claim(u32(row, 0)).page
                length = u32(overflow, 1)
                if overflow[0] == 9:
                    assert length <= len(overflow) - 5
                    row = overflow[5:5 + length]
                else:
                    assert overflow[0] == 8 and u32(overflow, 5) == NONE
                    assert length > len(overflow) - 5
                    chunks = []
                    count = (length - 1) // (len(overflow) - 1) + 1
                    for j in range((len(overflow) - 9) // 4):
                        part = u32(overflow, 9 + 4 * j)
                        if j < count:
                            buf = claim(part).page
                            assert buf[0] == 9
                            chunks.append(buf[1:])
                        else:
                            assert part == NONE
                    row = b''.join(chunks)[:length]
                indirect.add(key)
            assert bool(flag) == (len(row) > leaf.max_inline)
            records[key] = row
    assert list(records) == sorted(records) and len(records) == u32(payload, tail + 12)
    free = set()
    index = u32(payload, 24)
    while index != NONE:
        at = (index + 1) * size
        assert index not in free and index not in owned and payload[at] == 1
        free.add(index)
        index = u32(payload, at + 1)
    return meta + 16, tail + 4, owned, free, records, len(children), len(indirect)


def verify(source, dest, edited):
    header, before = read(source)
    new, after = read(dest)
    assert new == dict(header, length=len(after))
    size = u32(before, 20)
    root, high, owned, free, *_ = layout(before)
    next_root, next_high, used, vacant, records, leaves, overflow = layout(after)
    assert (root, high) == (next_root, next_high)
    expected = {}
    for c in edited['comments']:
        fields = expected.setdefault(int(c['address_key'], 16), [b'\xff' * 4] * 5)
        text = c['text'].encode()
        fields[TYPES.index(c['type'])] = struct.pack('>I', len(text)) + text
    assert records == {k: b''.join(v) for k, v in expected.items()}
    assert u64(after, high) == max([u64(before, high), *expected])
    added = set(range(len(before) // size - 1, len(after) // size - 1))
    assert used - owned == added and vacant == free | (owned - used)
    # Every other byte, including existing free blocks and history, must match.
    check = bytearray(before)
    for start, end in [(24, 28), (root, root + 4), (high, high + 12)]:
        check[start:end] = after[start:end]
    for index in owned:
        start = size * (index + 1)
        check[start:start + size] = after[start:start + size]
        if index in vacant:
            assert not any(after[start + 5:start + size])
    assert check == after[:len(before)]
    print(f'{dest.name}: {leaves} leaves, {overflow} indirect rows, {len(added)} appended, '
          f'{len(vacant - free)} released, {len(after):,} unpacked bytes checked.')
    return leaves, overflow


def mismatched_separator(source, dest):
    """Keep container lengths and checksum valid while changing one parent key."""
    blob = source.read_bytes()
    payload = bytearray(read(source)[1])
    root_at = layout(payload)[0]
    root = (u32(payload, root_at) + 1) * u32(payload, 20) + 5
    assert payload[root] == 0
    payload[root + 12] ^= 1
    raw = zlib.compressobj(wbits=-15)
    packed = raw.compress(payload) + raw.flush()
    descriptor = struct.pack('<IIII', 0x08074b50, zlib.crc32(payload), len(packed), len(payload))
    dest.write_bytes(blob[:6 + blob[5] + 41] + packed + descriptor)
    assert read(dest)[1] == payload


def grow(original):
    edited = copy.deepcopy(original)
    # Remove PRE, keep EOL, add the remaining columns and new addresses on both blocks.
    fields = [original['comments'][0]]
    for kind in TYPES[2:]:
        fields.append(comment(original, 0, 24, kind, '' if kind == 'POST' else 'café 🦉'))
    # Cross the inline and direct-buffer cutoffs, then end on and past data-page boundaries.
    for delta, length in enumerate((4058, 4059, 16354, 16355, 16358, 16359, 32736, 32737)):
        text = ('0123456789abcdef' * (length // 16 + 1))[:length]
        fields.append(comment(original, 0, delta, 'PRE', text))
    for i in range(135):
        fields.append(comment(original, 1, 100 + i, 'EOL', f'line {i}\n' + 'y' * 240))
    edited['comments'] = ordered(fields)
    return edited


def checks(binary, work, source):
    original = project(binary, source)
    large = grow(original)
    full = work / 'grown.gzf'
    write(binary, source, full, large)
    leaves, overflow = verify(source, full, large)
    assert leaves >= 3 and overflow == 7
    reopen(full, large)

    reduced = copy.deepcopy(original)
    reduced['comments'].append(comment(original, 0, 45, 'PLATE', 'short'))
    reduced['comments'].append(comment(original, 1, 128, 'POST', 'final'))
    reduced['comments'].insert(0, comment(original, 0, 1, 'PRE', 'now inline'))
    reduced['comments'].insert(1, comment(original, 0, 7, 'PRE', 'also inline'))
    small = work / 'collapsed.gzf'
    write(binary, full, small, reduced)
    assert verify(full, small, reduced) == (1, 0)
    reopen(small, reduced)

    empty = work / 'empty.gzf'
    cleared = dict(original, comments=[])
    write(binary, small, empty, cleared)
    assert verify(small, empty, cleared) == (0, 0)
    reopen(empty, cleared)

    restored = work / 'restored.gzf'
    write(binary, empty, restored, original)
    assert verify(empty, restored, original) == (1, 0)
    reopen(restored, original)

    dense = work / 'dense.gzf'
    ghidra(work, source, 'SangGzfWriteSeed.java', dense, 'GZF_DENSE_CREATED')
    mixed = project(binary, dense)
    mixed['comments'] = ordered([c for c in mixed['comments'] if c['text'] != 'second'] + [
        comment(mixed, 0, 16, 'PLATE', 'new first key'),
        comment(mixed, 1, 222, 'EOL', 'new last key')])
    mixed['bookmarks'][0]['description'] = 'kept with an edit'
    changed = work / 'mixed.gzf'
    write(binary, dense, changed, mixed)
    reopen(changed, mixed)

    bad = work / 'bad.gzf'
    inconsistent = work / 'inconsistent.gzf'
    mismatched_separator(full, inconsistent)
    write(binary, inconsistent, bad, reduced, refused=True)
    write(binary, source, source, large, refused=True)
    write(binary, source, full, large, refused=True)
    write(binary, source, bad, original, refused=True)
    write(binary, source, bad, large, refused=True, flag=None)
    write(binary, source, bad, large, refused=True, flag='--unknown')
    rejected = [
        lambda p: p['comments'].reverse(),
        lambda p: p['comments'].insert(0, p['comments'][0]),
        lambda p: p['comments'][0].update(type='UNKNOWN'),
        lambda p: p['comments'][0].update(text='bad\0text'),
        lambda p: p['comments'][0].update(address='0x140000001'),
        lambda p: p['comments'][0].update(address_key='0x1000000000000000'),
        lambda p: p['comments'][0].update(text=None),
        lambda p: p['comments'].append(comment(p, 1, 4096, 'EOL', 'past end')),
        lambda p: p['memory'][0].update(size=65),
        lambda p: p['functions'][0].update(name='other'),
        lambda p: p['bookmarks'].pop(),
        lambda p: p.update(comments=None),
    ]
    for modify in rejected:
        invalid = copy.deepcopy(large)
        modify(invalid)
        write(binary, source, bad, invalid, refused=True)
    print(f'Refused {len(rejected) + 6} invalid requests, missing opt-in, no-op or overwrite attempts.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    build = HERE.parent / 'build'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build, prefix='gzf-edit-') as folder:
        work = Path(folder)
        source, _ = fixture(work)
        checks(args.binary.resolve(), work, source)
