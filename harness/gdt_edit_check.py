"""Create a GDT, check every unpacked byte of each edit and reopen all copies in Ghidra."""
import argparse
import copy
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gzf_write_payload import Leaf, u32
from packed_archives_check import read

SAMPLE = '/lab/types/Sample'
WORD = '/lab/types/Word'
INDIRECT = '/lab/types/Indirect'
NEIGHBOR = '/lab/types/Neighbor0'


def oracle(ghidra, work):
    jars = sorted(ghidra.glob('*/*/lib/*.jar'))
    assert jars, ghidra
    cp = os.pathsep.join(map(str, [work, *jars]))
    slot = [sys.executable, '-I', HERE / 'slot.py', 'ghidra', '--']
    subprocess.run([*slot, 'javac', '-proc:none', '-cp', cp, '-d', work,
                    HERE / 'gdt_edit_script/GdtEditFixture.java'], check=True)

    def run(action, *paths):
        cmd = [*slot, 'java', '-Djava.awt.headless=true', '-Dpdb.cache.enabled=false',
               f'-Djava.io.tmpdir={work}', f'-Duser.home={work}', f'-Dapplication.cachedir={work}',
               '-cp', cp, 'GdtEditFixture', ghidra.parent, action, *paths]
        output = subprocess.check_output(cmd, text=True, encoding='utf-8')
        layouts = [json.loads(line[11:]) for line in output.splitlines() if line.startswith('GDT_LAYOUT ')]
        assert len(layouts) == len(paths), output[-800:]
        return layouts
    return run


def leaves(data, table):
    block = u32(data, 20)

    def walk(page_id):
        base = (page_id + 1) * block + 5
        page = data[base:base + block - 5]
        if page[0] == 0:
            for i in range(u32(page, 1)):
                yield from walk(u32(page, 13 + 12 * i))
        else:
            assert page[0] == 1
            yield Leaf(base, page)

    for catalog in walk(u32(data, block + 11)):
        for _, indirect, meta in catalog.records():
            assert not indirect
            n = u32(meta, 0)
            if meta[4:4 + n].decode() == table and u32(meta, len(meta) - 16) == 0xffffffff:
                yield from walk(u32(meta, n + 8))


def locate(data, key, ordinal):
    table = 'Composite Data Types' if ordinal is None else 'Component Data Types'
    pages = list(leaves(data, table))
    assert len(pages) > 1
    for leaf in pages:
        for slot, indirect, row in leaf.records():
            if indirect:
                continue
            if ordinal is None:
                if int.from_bytes(leaf.page[slot - 8:slot], 'big') == key:
                    return leaf, slot, row
            elif int.from_bytes(row[:8], 'big') == key and u32(row, len(row) - 4) == ordinal:
                return leaf, slot, row
    raise AssertionError((table, key, ordinal))


def string_size(row, pos):
    length = u32(row, pos)
    return 4 if length == 0xffffffff else 4 + length


def verify_bytes(source, dest, key, ordinal, action, text):
    header, before = read(source)
    new_header, after = read(dest)
    assert header == new_header
    leaf, target, record = locate(before, key, ordinal)
    pos = string_size(record, 0) if ordinal is None else 20
    if action == '--field-comment':
        pos += string_size(record, pos)
    encoded = text.encode()
    changed = (record[:pos] + struct.pack('>I', len(encoded)) + encoded +
               record[pos + string_size(record, pos):])
    expected = bytearray(before)
    end = len(leaf.page)
    for slot, _, row in leaf.records():
        if slot == target:
            row = changed
        start = end - len(row)
        assert start >= 13 * (leaf.count + 1)
        struct.pack_into('>I', expected, leaf.base + slot, start)
        expected[leaf.base + start:leaf.base + end] = row
        end = start
    if end > leaf.first:
        expected[leaf.base + leaf.first:leaf.base + end] = bytes(end - leaf.first)
    assert expected == after, dest
    return len(after)


def edit(binary, source, dest, *args, success=False):
    before = source.read_bytes(), source.stat().st_mtime_ns
    existing = dest.read_bytes() if dest.exists() else None
    p = subprocess.run([binary, 'edit-gdt', source, dest, *args], capture_output=True, timeout=30)
    assert before == (source.read_bytes(), source.stat().st_mtime_ns)
    assert not p.stdout
    if success:
        assert existing is None and p.returncode == 0 and dest.is_file(), p.stderr
    else:
        assert p.returncode in (1, 2) and p.stderr, (args, p)
        if existing is None:
            assert not os.path.lexists(dest)
        else:
            assert dest.read_bytes() == existing
    return p.stderr


def malformed(binary, source, original, rejected):
    """Keep framing and CRC valid so malformed records exercise selection and validation."""
    blob = source.read_bytes()
    damaged = source.with_name('invalid-record.gdt')
    raw = read(source)[1]
    prefix = blob[:6 + blob[5] + 41]

    def patch(offset, value, *args):
        payload = raw[:offset] + value + raw[offset + len(value):]
        stream = zlib.compressobj(wbits=-15)
        compressed = stream.compress(payload) + stream.flush()
        descriptor = struct.pack('<IIII', 0x08074b50, zlib.crc32(payload), len(compressed), len(payload))
        damaged.write_bytes(prefix + compressed + descriptor)
        assert read(damaged)[1] == payload
        return edit(binary, damaged, rejected, *args)

    leaf, slot, _ = locate(raw, original['/lab/types/Neighbor1']['key'], None)
    start = leaf.base + u32(leaf.page, slot)
    assert b'AmbiguousEdit' in patch(start + 4, b'Neighbor0', NEIGHBOR, '--description', 'new')
    assert b'InvalidRecord' in patch(start, b'\xff' * 4, SAMPLE, '--description', 'new')
    leaf, slot, row = locate(raw, original[SAMPLE]['key'], 1)
    start = leaf.base + u32(leaf.page, slot)
    assert b'AmbiguousEdit' in patch(start + len(row) - 4, bytes(4), SAMPLE, '--field-comment', '0', 'x')
    assert b'InvalidRecord' in patch(start + 20, b'\x7f' * 4, SAMPLE, '--field-name', '1', 'x')


def check(binary, ghidra, work):
    reference = oracle(ghidra, work)
    source = work / 'original.gdt'
    original, = reference('create', source)
    assert len(original) == 305 and original[SAMPLE]['fields'][3]['bitSize'] == 3
    assert original[WORD]['kind'] == 'union' and original['/Gapped']['fields'][1]['ordinal'] == 8
    assert original[SAMPLE]['fields'][4]['bitSize'] == 0
    before = source.read_bytes(), source.stat().st_mtime_ns
    data = read(source)[1]
    dense, _, _ = locate(data, original[NEIGHBOR]['key'], 0)
    roomy, _, row = locate(data, original[SAMPLE]['key'], 3)
    assert 0 < dense.free < 1000 and roomy.free > roomy.max_inline
    fill = 'keep 0' + 'x' * dense.free
    maximum = 'm' * (roomy.max_inline - len(row))
    changes = [
        (SAMPLE, '--description', None, 'Δ measurement\nline two'),
        (SAMPLE, '--field-name', 1, 'measured_µV'),
        (SAMPLE, '--field-name', 2, 'link'),
        (SAMPLE, '--field-comment', 3, '⚑ high priority'),
        (WORD, '--description', None, 'One reading'),
        (WORD, '--field-comment', 0, 'i'),
        (WORD, '--field-name', 1, 'decimal'),
        ('/Gapped', '--field-name', 8, 'last'),
        (SAMPLE, '--field-comment', 0, ''),
        (SAMPLE, '--description', None, ''),
        (NEIGHBOR, '--field-comment', 0, fill),
        (SAMPLE, '--field-comment', 3, maximum),
    ]
    expected = copy.deepcopy(original)
    copies = [source]
    expected_copies = []
    total = 0
    for index, (path, action, ordinal, text) in enumerate(changes):
        dest = work / f'edit-{index}.gdt'
        args = [] if ordinal is None else [str(ordinal)]
        edit(binary, copies[-1], dest, path, action, *args, text, success=True)
        layout = expected[path]
        total += verify_bytes(copies[-1], dest, layout['key'], ordinal, action, text)
        if ordinal is None:
            layout['description'] = text
        else:
            field, = [f for f in layout['fields'] if f['ordinal'] == ordinal]
            field[action.removeprefix('--field-')] = text
        copies.append(dest)
        expected_copies.append(copy.deepcopy(expected))

    bad = [
        ('Sample', '--description', 'short name'), ('/missing', '--description', 'none'),
        (SAMPLE, '--description', 'Sample record'), (SAMPLE, '--field-name', '1', 'tag'),
        (SAMPLE, '--field-name', '0', ''), (SAMPLE, '--field-name', '0', 'two words'),
        (SAMPLE, '--field-name', '1', 'two\u2003words'), (SAMPLE, '--field-name', '1', 'reading'),
        (SAMPLE, '--field-comment', '5', 'missing'), ('/Gapped', '--field-name', '1', 'gap'),
        (INDIRECT, '--description', 'short'), (INDIRECT, '--field-comment', '0', 'short'),
        (SAMPLE, '--rename', 'other'), (SAMPLE, '--description', 'two', 'args'),
        (SAMPLE, '--field-name', 'no ordinal'), (SAMPLE, '--description', 'x' * 6000),
        *[(SAMPLE, '--field-comment', n, 'invalid') for n in ('-1', '+1', '', '1x', '2147483648', '4294967296')],
    ]
    rejected = work / 'rejected.gdt'
    for args in bad:
        edit(binary, source, rejected, *args)
    malformed(binary, source, original, rejected)
    assert b'zero-width' in edit(binary, source, rejected, SAMPLE, '--field-name', '4', 'invalid')
    assert b'page space' in edit(binary, source, rejected, NEIGHBOR, '--field-comment', '0', fill + 'x')
    assert b'inline' in edit(binary, source, rejected, SAMPLE, '--field-comment', '3', maximum + 'x')
    valid = SAMPLE, '--description', 'new'
    damaged = work / 'corrupt.gdt'
    blob = bytearray(source.read_bytes())
    blob[-12] ^= 1
    damaged.write_bytes(blob)
    edit(binary, damaged, rejected, *valid)
    damaged.write_bytes(source.read_bytes().replace(b'Archive', b'Program', 2))
    edit(binary, damaged, rejected, *valid)
    edit(binary, source, source, *valid)
    edit(binary, source, copies[1], *valid)
    alias = work / 'alias.gdt'
    alias.symlink_to(source)
    edit(binary, source, alias, *valid)
    assert alias.is_symlink()
    actual = reference('read', *copies)
    for path, got, want in zip(copies, actual, [original, *expected_copies], strict=True):
        assert got == want, (path, [k for k in got.keys() | want.keys() if got.get(k) != want.get(k)])
    assert before == (source.read_bytes(), source.stat().st_mtime_ns)
    print(f'Ghidra reopened the original and {len(changes)} copies, {len(original)} composites each. '
          f'Checked {total:,} unpacked bytes, {dense.free} bytes of free space, '
          f'{roomy.max_inline}-byte inline limit and {len(bad) + 12} refusals.')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without -O so the archive checks are enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--ghidra', type=Path, default=Path('/Applications/ghidra_12.0.3/Ghidra'))
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='exsanguinate-gdt-') as directory:
        check(options.binary.resolve(), options.ghidra.resolve(), Path(directory).resolve())
