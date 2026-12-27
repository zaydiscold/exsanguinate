"""Exercise per-program edit transactions with the real batch manager."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from project_workflow import embedded, example


def check(binary, root):
    def run(*args, status=0):
        result = subprocess.run([binary, *args], cwd=root, capture_output=True, timeout=60)
        assert result.returncode == status, (args, result.returncode, result.stderr[:400])
        if status == 2:
            assert not result.stdout and result.stderr
        return result.stdout

    def write(name, value):
        raw = json.dumps(value, ensure_ascii=False).encode()
        (root / name).write_bytes(raw)
        return raw

    before = example()
    first = write('one.json', before)
    second = write('two.json', {**before, 'name': 'second'})
    stale = example()
    stale['functions'][0]['name'] = 'preserve'
    third = write('stale.json', stale)
    edit = {'version': 1, 'operations': [
        {'op': 'set_comment', 'type': 'end-of-line', 'address': '0x1004', 'text': 'Check units °C'},
        {'op': 'assert_function', 'address': '0x1000', 'name': 'decode'},
        {'op': 'rename_function', 'address': '0x1000', 'from': 'decode', 'name': 'decode_sample'},
    ]}
    script = write('edit.json', edit)
    saved = run('batch', 'script', 'review', 'edit.json', 'one.json', 'stale.json', 'two.json', status=1)
    out = root / 'review'
    assert (out / 'index.json').read_bytes() == saved
    report = json.loads(saved)
    assert embedded((out / 'index.html').read_bytes(), b'projects') == report
    assert report['mode'] == 'script' and report['succeeded'] == 2 and report['failed'] == 1
    assert [item['ok'] for item in report['items']] == [True, False, True]
    assert 'operation 2' in report['items'][1]['error'], report
    assert not (out / '2.json').exists() and not (out / '2.html').exists()
    for i, name in ((1, 'one.json'), (3, 'two.json')):
        raw = (out / f'{i}.json').read_bytes()
        assert run('script', name, 'edit.json') == raw
        assert run('workbench', f'review/{i}.json') == (out / f'{i}.html').read_bytes()
        project = json.loads(raw)
        assert project['functions'][0]['name'] == 'decode_sample'
        assert project['comments'][0]['text'] == 'Check units °C'
        assert project['capture'] == before['capture']
    run('bundle', 'pack', 'review', 'review.bundle')
    run('bundle', 'unpack', 'review.bundle', 'reopened')
    assert {p.name for p in (root / 'reopened').iterdir()} == {p.name for p in out.iterdir()}
    for path in out.iterdir():
        assert path.read_bytes() == (root / 'reopened' / path.name).read_bytes(), path.name
    write('bound.json', {**edit, 'project_sha256': sha256(first).hexdigest()})
    result = json.loads(run('batch', 'script', 'bound', 'bound.json', 'two.json', 'one.json', status=1))
    assert [r['ok'] for r in result['items']] == [False, True]
    (root / 'empty').touch()
    (root / 'link').symlink_to('edit.json')
    (root / 'large').write_bytes(b' ' * (512 * 1024 + 1))
    for name in ('empty', 'link', 'missing', 'large'):
        run('batch', 'script', 'failed', name, 'one.json', status=2)
        assert not (root / 'failed').exists()
    run('batch', 'script', 'review', 'edit.json', 'one.json', status=2)
    assert (out / 'index.json').read_bytes() == saved
    for name, raw in [('one.json', first), ('two.json', second), ('stale.json', third), ('edit.json', script)]:
        assert (root / name).read_bytes() == raw
    print('Batch script passed two project edits, per-project rollback, revision checks and exact workbench reopen')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        check(Path(sys.argv[1]).resolve(), Path(folder))
