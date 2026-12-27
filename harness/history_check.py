"""Exercise local workbench version history using the built Exsanguinate CLI."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory


def history_check(binary, root):
    def history(*args):
        return subprocess.run([binary, 'history', *args], cwd=root,
                              capture_output=True, timeout=30)

    def ok(*args):
        result = history(*args)
        assert result.returncode == 0, (args, result)
        return result.stdout

    def rejected(*args):
        result = history(*args)
        assert result.returncode > 0 and result.stderr and not result.stdout, (args, result)

    def save(path, comment):
        return json.loads(ok('save', path, store, comment))['version']

    def listing():
        result = json.loads(ok('list', store))
        assert result['exsanguinate_history'] == 1
        return result['versions']

    store = root / 'versions'
    project = root / 'workbench.json'
    first = (
        b'{\r\n  "bloodwork_project": 1, "functions": [], "strings": [],\r\n'
        b'  "labels": [{"address":"0x20","name":"old"}], "example": 1.2300e+04\r\n}\r\n'
    )
    second = first.replace(b'"old"', '"café"'.encode()).rstrip()
    first_comment = 'First "version" \\ tab\t and emoji 🫀\nnext line'
    missing = root / 'missing.json'
    destination = root / 'restored.json'

    rejected('list', store)
    rejected('export', store, '1', destination)
    assert not destination.exists()
    invalid_projects = (
        b'{"functions":[],"strings":[]}',
        b'{"bloodwork_project":2,"functions":[],"strings":[]}',
        b'{"bloodwork_project":1,"functions":[],"strings":[],"labels":[{"address": "no", "name": "x"}]}',
        b'{"bloodwork_project":1,"functions":[],"strings":[],"comments":[{"address":"0x20","text":9}]}',
        b'{"bloodwork_project":1,"functions":',
    )
    for bad in invalid_projects:
        project.write_bytes(bad)
        rejected('save', project, store, 'invalid')
        assert not store.exists()
    with project.open('wb') as stream:
        stream.truncate((16 << 20) + 1)
    rejected('save', project, store, 'oversized')
    assert not store.exists()
    project.write_bytes(first)
    rejected('save', project, store, 'é' * 2049)
    assert not store.exists()
    occupied = root / 'occupied'
    occupied.mkdir()
    (occupied / 'keep.txt').write_bytes(b'leave me alone')
    rejected('save', project, occupied, 'unrelated directory')
    assert sorted(p.name for p in occupied.iterdir()) == ['keep.txt']
    alias = root / 'history-symlink'
    alias.symlink_to(occupied, target_is_directory=True)
    rejected('save', project, alias, 'symlink to directory')
    rejected('save', project, f'{alias}/', 'symlink with trailing slash')

    assert save(project, first_comment) == 1
    record1 = store / 'v00000001.snapshot'
    record2 = store / 'v00000002.snapshot'
    saved1 = record1.read_bytes()
    head1 = (store / '.head').read_bytes()
    project.write_bytes(second)
    assert save(project, '') == 2
    saved2 = record2.read_bytes()
    head2 = (store / '.head').read_bytes()
    assert record1.read_bytes() == saved1
    assert listing() == [
        {'version': 1, 'comment': first_comment, 'bytes': len(first)},
        {'version': 2, 'comment': '', 'bytes': len(second)},
    ]

    # Verify the full record independently of the implementation's reader.
    for version, comment, snapshot, record in (
        (1, first_comment, first, saved1), (2, '', second, saved2),
    ):
        content, checksum = record[:-32], record[-32:]
        encoded_comment = comment.encode()
        assert content == struct.pack('<8sQI', b'EXSHIST1', version, len(encoded_comment)) + encoded_comment + snapshot
        assert checksum == hashlib.sha256(content).digest()

    ok('export', store, '1', destination.name)
    assert destination.read_bytes() == first
    reopened = subprocess.run([binary, 'workbench', destination], capture_output=True, timeout=30)
    assert reopened.returncode == 0 and b'<!doctype html>' in reopened.stdout.lower(), reopened.stderr
    project.unlink()
    ok('export', store, '2', missing)
    assert missing.read_bytes() == second
    for existing in (destination, store, record1):
        rejected('export', store, '2', existing)
    assert destination.read_bytes() == first
    assert record1.read_bytes() == saved1
    dangling = root / 'output-link.json'
    dangling.symlink_to(root / 'absent-target.json')
    rejected('export', store, '1', dangling)
    assert dangling.is_symlink() and not dangling.exists()
    assert not (root / 'absent-target.json').exists()
    hardlink = root / 'existing-hardlink.json'
    os.link(destination, hardlink)
    rejected('export', store, '2', hardlink)
    assert hardlink.read_bytes() == first
    rejected('export', store, '1', store / 'extra.json')
    store_alias = root / 'store-alias'
    store_alias.symlink_to(store, target_is_directory=True)
    rejected('export', store, '1', store_alias / 'extra.json')
    assert not (store / 'extra.json').exists()
    for version in ('0', '-1', '../1', '3', '999999999999999999999999'):
        rejected('export', store, version, root / 'failed.json')
    assert not (root / 'failed.json').exists()

    def replace(path, data):
        path.unlink()
        path.write_bytes(data)

    broken_export = root / 'corrupt.json'
    for position in (0, 20, 20 + len(first_comment.encode()), -1):
        damaged = bytearray(saved1)
        damaged[position] ^= 1
        replace(record1, damaged)
        rejected('list', store)
        rejected('export', store, '1', broken_export)
        rejected('save', missing, store, 'refuse corrupt history')
        assert not broken_export.exists()
    # Even a record with a valid checksum must identify its own version and contain a valid project.
    invalid_payload = struct.pack('<8sQI', b'EXSHIST1', 1, 0) + invalid_projects[0]
    for wrong_record in (saved2, invalid_payload + hashlib.sha256(invalid_payload).digest()):
        replace(record1, wrong_record)
        rejected('export', store, '1', broken_export)
        assert not broken_export.exists()
    record1.unlink()
    rejected('list', store)
    rejected('export', store, '2', broken_export)
    record1.symlink_to(record2)
    rejected('list', store)
    rejected('export', store, '1', broken_export)
    record1.unlink()
    if hasattr(os, 'mkfifo'):
        os.mkfifo(record1)
        rejected('export', store, '1', broken_export)
        record1.unlink()
    record1.write_bytes(saved1)
    record2.unlink()
    rejected('list', store)
    rejected('save', missing, store, 'missing latest version')
    record2.write_bytes(saved2)
    (store / '.head').write_bytes(head2[:-1])
    rejected('list', store)
    rejected('export', store, '1', broken_export)
    assert not broken_export.exists()

    # A complete version remains readable if publication was interrupted before the head advanced.
    (store / '.head').write_bytes(head1)
    pending = store / '.v00000003.snapshot.blood-tmp-123-456'
    pending.write_bytes(b'incomplete staging file')
    assert [row['version'] for row in listing()] == [1, 2]
    with ThreadPoolExecutor(max_workers=5) as workers:
        writers = [workers.submit(save, missing, f'parallel {i}') for i in range(4)]
        for _ in range(8):
            versions = [row['version'] for row in listing()]
            assert versions == list(range(1, len(versions) + 1))
        result = [writer.result() for writer in writers]
    assert sorted(result) == [3, 4, 5, 6]
    rows = listing()
    assert [row['version'] for row in rows] == list(range(1, 7))
    assert sorted(row['comment'] for row in rows[2:]) == [f'parallel {i}' for i in range(4)]
    assert record1.read_bytes() == saved1 and record2.read_bytes() == saved2
    assert sorted(p.name for p in store.iterdir() if '.blood-tmp-' in p.name) == [pending.name]


if __name__ == '__main__':
    executable = Path(sys.argv[1]).resolve()
    with TemporaryDirectory(prefix='exsanguinate-history-') as directory:
        history_check(executable, Path(directory))
    print('History save, list, byte-identical export, concurrency, and refusal checks passed')
