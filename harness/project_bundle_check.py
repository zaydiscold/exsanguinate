"""Exercise native bundle transport without launching a workbench or a sample."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile


def run(binary, *args, code=0, **kwargs):
    command = [binary, *args]
    result = subprocess.run(command, capture_output=True, timeout=30, **kwargs)
    assert result.returncode == code, (command, result.returncode, result.stderr)
    if args[0] == 'bundle' and code:
        assert not result.stdout and result.stderr, result
    else:
        assert not result.stderr, result
    return result.stdout


def embedded(page, field):
    match = re.search(rb"<div hidden id='" + field + rb"'>([A-Za-z0-9+/=]+)</div>", page)
    assert match
    return base64.b64decode(match[1], validate=True)


def checked_page(page, field, raw):
    assert embedded(page, field) == raw
    scripts = re.findall(rb'<script>(.*?)</script>', page, flags=re.S)
    assert len(scripts) == 1
    digest = base64.b64encode(hashlib.sha256(scripts[0]).digest())
    assert b"default-src 'none'" in page
    assert b"script-src 'sha256-" + digest + b"'" in page


def fixture(name, address, processor):
    return dict(bloodwork_project=1, format='Test', processor=processor, strings=[],
                functions=[dict(address=address, name=name, **{'import': True})],
                comments=[dict(address=address, type='EOL', text='saved note λ')],
                bookmarks=[dict(address=address, type='Note', description='keep')],)


def restricted_write():
    import resource
    import signal

    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))


def roundtrip(binary, root):
    source = root / 'inputs'
    source.mkdir()
    alpha, bad, beta = [source / name for name in ['alpha "\nλ.json', 'bad.json', 'beta.json']]
    literal = '</script><script>throw 1</script>'
    alpha.write_bytes(b' \t' + json.dumps(fixture(literal, '0x1000', 'AARCH64'), ensure_ascii=False).encode() + b'\r\n')
    bad.write_bytes(b'{}')
    beta.write_text(json.dumps(fixture('beta', '0x2000', 'x86'), indent=2) + '\n')
    collection = root / 'collection'
    original = json.loads(run(binary, 'batch', 'process', collection, alpha, bad, beta, code=1))
    assert [item['ok'] for item in original['items']] == [True, False, True]

    # A saved edit makes the original HTML and the index summary stale.
    beta_project = json.loads(beta.read_bytes())
    beta_project['comments'].append(dict(address='0x2001', text='an edit after batch'))
    edited = json.dumps(beta_project, indent=4).encode() + b'\r\n'
    (collection / '3.json').write_bytes(edited)
    snapshots = {1: alpha.read_bytes(), 3: edited}
    pages = {i: run(binary, 'workbench', collection / f'{i}.json') for i in snapshots}
    for name in ['index.html', '1.html', '3.html', 'extra.html']:
        (collection / name).write_text(literal)

    bundle = root / 'saved.bundle'
    run(binary, 'bundle', 'pack', collection, bundle)
    assert bundle.stat().st_mode & 0o077 == 0
    expect = bundle.read_bytes()
    assert snapshots[1] in expect and snapshots[3] in expect
    run(binary, 'bundle', 'pack', collection, bundle, code=2)
    assert bundle.read_bytes() == expect
    dangling = root / 'dangling.bundle'
    dangling.symlink_to(root / 'absent.bundle')
    run(binary, 'bundle', 'pack', collection, dangling, code=2)
    assert dangling.is_symlink() and not dangling.exists()
    shutil.rmtree(collection)
    shutil.rmtree(source)

    restored = root / 'restored'
    run(binary, 'bundle', 'unpack', bundle, restored)
    assert restored.stat().st_mode & 0o077 == 0
    assert {p.name for p in restored.iterdir()} == {
        '1.json', '1.html', '3.json', '3.html', 'index.json', 'index.html',
    }
    for i, raw in snapshots.items():
        assert (restored / f'{i}.json').read_bytes() == raw
        page = (restored / f'{i}.html').read_bytes()
        assert page == pages[i] and literal.encode() not in page
        checked_page(page, b'payload', raw)
    original['items'][2]['comments'] += 1
    index = (restored / 'index.json').read_bytes()
    assert json.loads(index) == original
    home = (restored / 'index.html').read_bytes()
    checked_page(home, b'projects', index)
    assert b"open.href=row.id+'.html'" in home and b"save.href=row.id+'.json'" in home

    duplicate = root / 'again.bundle'
    run(binary, 'bundle', 'pack', restored, duplicate)
    assert duplicate.read_bytes() == expect
    run(binary, 'bundle', 'unpack', bundle, restored, code=2)
    run(binary, 'bundle', 'unpack', bundle, duplicate, code=2)
    linked = root / 'linked-dir'
    linked.symlink_to(restored, target_is_directory=True)
    run(binary, 'bundle', 'unpack', bundle, linked, code=2)
    run(binary, 'bundle', 'pack', str(linked) + '/', root / 'dir-link.bundle', code=1)
    assert linked.is_symlink() and (restored / 'index.json').read_bytes() == index

    if os.name == 'posix':
        partial = root / 'partial'
        run(binary, 'bundle', 'unpack', bundle, partial, code=2, preexec_fn=restricted_write)
        assert not partial.exists()
        large_project = root / 'large.json'
        large_project.write_bytes(snapshots[1] + b' ' * 8192)
        large_collection = root / 'large-collection'
        run(binary, 'batch', 'process', large_collection, large_project)
        partial_bundle = root / 'short-write.bundle'
        run(binary, 'bundle', 'pack', large_collection, partial_bundle, code=2, preexec_fn=restricted_write)
        assert not partial_bundle.exists()
        assert not list(root.glob('.short-write.bundle.blood-tmp-*'))
    print('Restored 2 byte-identical snapshots and 3 regenerated pages with the failed batch row preserved.')
    return bundle, restored


def signed(body):
    return body + hashlib.sha256(body).digest()


def header(mode, rows):
    return b'EXSBNDL1' + struct.pack('<II', mode, rows)


def row(label, snapshot=b'', error=b''):
    return struct.pack('<III', len(label), len(snapshot), len(error)) + label + snapshot + error


def invalid_inputs(binary, root, bundle, collection):
    raw = bundle.read_bytes()
    snapshot = (collection / '1.json').read_bytes()
    corrupt = root / 'invalid.bundle'
    absent = root / 'absent-restore'
    good_row = row(b'./local', snapshot)
    samples = [
        raw[:-1],
        raw[:-1] + bytes([raw[-1] ^ 1]),
        b'PK\x03\x04',
        signed(header(5, 1) + good_row),
        signed(header(1, 257)),
        signed(header(1, 2) + good_row),
        signed(header(1, 1) + good_row + b'\0'),
        signed(header(1, 1) + struct.pack('<III', 0xffffffff, 0, 1)),
        signed(header(1, 1) + row(b'\xff', snapshot)),
        signed(header(1, 1) + row(b'./local', error=b'\xff')),
        signed(header(1, 1) + row(b'./local', snapshot, b'also failed')),
        signed(header(1, 1) + row(b'./local', b'{}')),
        signed(header(1, 1) + row(b'./local', error=b'failed')),
    ]
    for invalid in samples:
        corrupt.write_bytes(invalid)
        run(binary, 'bundle', 'unpack', corrupt, absent, code=1)
        assert not absent.exists() and corrupt.read_bytes() == invalid
    with corrupt.open('wb') as large:
        large.truncate((64 << 20) + 1)
    run(binary, 'bundle', 'unpack', corrupt, absent, code=2)
    assert not absent.exists()

    # Archive metadata can resemble an absolute path, but stays a display label.
    outside = root / 'outside.json'
    outside.write_bytes(b'keep')
    safe = root / 'safe'
    corrupt.write_bytes(signed(header(2, 1) + row(str(outside).encode(), snapshot)))
    run(binary, 'bundle', 'unpack', corrupt, safe)
    item = json.loads((safe / 'index.json').read_bytes())['items'][0]
    assert item['input'] == str(outside) and item['snapshot'] == '1.json'
    assert {p.name for p in safe.iterdir()} == {'1.json', '1.html', 'index.json', 'index.html'}
    assert outside.read_bytes() == b'keep'

    output = root / 'refused.bundle'
    index = collection / 'index.json'
    original_index = index.read_bytes()
    for update in [{'snapshot': '../outside.json'}, {'workbench': '/tmp/reroute.html'}, {'id': 3}]:
        metadata = json.loads(original_index)
        metadata['items'][0].update(update)
        index.write_text(json.dumps(metadata))
        run(binary, 'bundle', 'pack', collection, output, code=1)
        assert not output.exists()
    index.unlink()
    index.symlink_to(outside)
    run(binary, 'bundle', 'pack', collection, output, code=2)
    index.unlink()
    index.write_bytes(original_index)

    project = collection / '1.json'
    project.write_bytes(b'{}')
    run(binary, 'bundle', 'pack', collection, output, code=1)
    project.unlink()
    project.symlink_to(safe / '1.json')
    run(binary, 'bundle', 'pack', collection, output, code=2)
    project.unlink()
    if hasattr(os, 'mkfifo'):
        os.mkfifo(project)
        run(binary, 'bundle', 'pack', collection, output, code=2)
    assert not output.exists() and outside.read_bytes() == b'keep'
    input_link = root / 'linked.bundle'
    input_link.symlink_to(bundle)
    run(binary, 'bundle', 'unpack', input_link, absent, code=2)
    assert not absent.exists()
    all_failed = root / 'all-failed'
    run(binary, 'batch', 'process', all_failed, root / 'missing.json', code=1)
    run(binary, 'bundle', 'pack', all_failed, output, code=1)
    assert not output.exists()
    print('Rejected malformed, oversized, symlinked, nonregular and overwrite inputs.')
    if os.name == 'posix':
        print('Forced short-write cleanup passed for pack and unpack.')


def import_roundtrip(binary, processors, root):
    from batch_check import elf

    alpha, beta = root / 'local-x86', root / 'local-aarch64'
    elf(alpha, 62, bytes.fromhex('b807000000c3'))
    elf(beta, 183, bytes.fromhex('e0008052c0035fd6'))
    imported = root / 'imported'
    run(binary, 'batch', 'import', imported, processors, alpha, beta)
    bundle, restored = root / 'imported.bundle', root / 'reopened'
    run(binary, 'bundle', 'pack', imported, bundle)
    expected = {p.name: p.read_bytes() for p in imported.iterdir()}
    shutil.rmtree(imported)
    alpha.unlink()
    beta.unlink()
    run(binary, 'bundle', 'unpack', bundle, restored)
    assert {p.name: p.read_bytes() for p in restored.iterdir()} == expected
    print('Local x86-64 and AArch64 ELF samples restored with all 6 batch artifacts byte-identical.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--processors', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='project-bundle-') as tmp:
        root = Path(tmp)
        bundle, collection = roundtrip(binary, root)
        invalid_inputs(binary, root, bundle, collection)
        if args.processors:
            import_roundtrip(binary, args.processors, root)


if __name__ == '__main__':
    main()
