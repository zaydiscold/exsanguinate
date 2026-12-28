"""Compare the native packed-trace reader with a fresh, immutable DBTrace reopen."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from packed_archives_check import read  # noqa: E402
from slot import slot  # noqa: E402

CASES = {'empty': (0, 0), 'sample': (5, 2), 'nested': (5, 3), 'large': (4097, 512)}


def reference(work):
    with slot('ghidra'):
        result = subprocess.run([
            'analyzeHeadless', work, 'TraceSeed', '-noanalysis', '-deleteProject',
            '-scriptPath', HERE / 'trace_script', '-preScript', 'SangTrace.java', work, *CASES,
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
    if result.returncode or 'SangTrace.java> SANG_TRACE_READY' not in result.stdout:
        raise SystemExit(f'Ghidra trace fixture failed\n{result.stdout[-4000:]}')


def reject(binary, *args, code=1):
    p = subprocess.run([binary, 'trace', *args], capture_output=True, timeout=30)
    assert p.returncode == code and not p.stdout and p.stderr, (args, p.returncode, p.stderr)


def malformed(sample):
    blob = sample.read_bytes()
    yield blob[:-1]
    yield blob.replace(b'Trace', b'Other', 1)
    yield blob[:-12] + bytes([blob[-12] ^ 1]) + blob[-11:]
    # Rebuild a valid outer item so the reader must check the database itself.
    _, db = read(sample)
    for old, new in [(b'Snapshots', b'NoSuchTbl'), (b'<context>', b'<invalid>'),
                     (b'\0\0\0\x07scratch', b'\0\0\0\x08scratch'),
                     (b'\x06renamed', b'\x05renamed')]:
        assert old in db and len(old) == len(new)
        changed = db.replace(old, new)
        encoder = zlib.compressobj(wbits=-15)
        compressed = encoder.compress(changed) + encoder.flush()
        yield blob[:6 + blob[5] + 41] + compressed + struct.pack(
            '<4sIII', b'PK\x07\x08', zlib.crc32(changed), len(compressed), len(changed))


def timeline(binary, path, kind, count):
    if count > 4096:
        reject(binary, '--timeline', path)
        return
    page = subprocess.check_output([binary, 'trace', '--timeline', path], timeout=30).decode()
    path.with_suffix('.html').write_text(page, encoding='utf-8')
    assert page.startswith('<!doctype html>') and page.endswith('</body></html>\n')
    if not count:
        assert 'No snapshots recorded.' in page and '<script>' not in page
        return
    assert page.count('<script>') == 1
    script = page.split('<script>')[1].split('</script>')[0]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in page
    if kind == 'sample':
        assert 'work &lt;tag&gt; &amp; &quot;quoted&quot;' in page and '<tag>' not in page
        assert 'renamed 🚀' in page and '>-3</button>' in page


def check(binary, work):
    reference(work)
    for kind, (count, threads) in CASES.items():
        path = work / f'{kind}.gzf'
        before = path.read_bytes()
        expected = json.loads(path.with_suffix('.json').read_bytes())
        assert len(expected['snapshots']) == count and len(expected['threads']) == threads
        if kind == 'nested':
            events = [row['event_thread'] for row in expected['snapshots']]
            assert [t and t['name'] for t in events] == [None, 'queue A', 'queue B', 'queue A2', 'detached']
            assert events[-1]['key'] not in {t['key'] for t in expected['threads']}
        if kind == 'large':
            assert len(expected['snapshots'][100]['description']) == 41000
        data = subprocess.check_output([binary, 'trace', path], timeout=30)
        actual = json.loads(data)
        if actual != expected:
            for field in ('name', 'threads', 'snapshots'):
                if actual.get(field) != expected[field]:
                    if field == 'snapshots':
                        for i, row in enumerate(actual.get(field, [])):
                            if i >= count or row != expected[field][i]:
                                raise AssertionError(f'{kind} snapshot row {i}: {str(row)[:300]}')
                    raise AssertionError(f'{kind} {field}: {str(actual.get(field))[:300]}')
            raise AssertionError(f'{kind}: unexpected extra fields')
        timeline(binary, path, kind, count)
        assert path.read_bytes() == before
    bad = work / 'bad.gzf'
    for n, blob in enumerate(malformed(work / 'sample.gzf'), 1):
        bad.write_bytes(blob)
        reject(binary, bad)
    reject(binary, code=2)
    reject(binary, '--timeline', code=2)
    reject(binary, '--unknown', work / 'sample.gzf', code=2)
    print(f'{len(CASES)} Ghidra traces matched, {sum(c for c, _ in CASES.values())} snapshots, '
          f'{sum(t for _, t in CASES.values())} listed threads, {n} malformed inputs refused, '
          'timeline markup and limit checked', flush=True)
    with slot('chromium'):
        subprocess.run(['node', HERE / 'trace_timeline_check.mjs', work], check=True, timeout=90)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sang-trace-') as tmp:
        check(args.binary.resolve(), Path(tmp).resolve())
