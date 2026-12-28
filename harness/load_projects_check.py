"""Open native project exports directly and recover a mixed collection from a bundle."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile

from import_xml_check import SAMPLE


def check(binary, root, packed):
    def run(*args, code=0):
        result = subprocess.run([binary, *args], capture_output=True, timeout=45)
        if result.returncode != code:
            raise ValueError((args, result.returncode, result.stderr[:450]))
        return result.stdout

    source, side, saved = root / 'Source.XmL', root / 'source.bytes', root / 'copy.JSON'
    source.write_text(SAMPLE, encoding='utf-8')
    side.write_bytes(b'XXabc\0' + 'A🙂\0'.encode('utf-16-le'))
    xml = run('import-xml', source)
    with_bytes = run('import-xml', source, side)
    assert 'sidecar_sha256' not in json.loads(xml) and 'sidecar_sha256' in json.loads(with_bytes)
    saved.write_bytes(with_bytes)
    assert run('open', source, '--bytes', side) == run('workbench', saved)
    assert not run('open', source, '--bytes', root / 'missing.bytes', code=2)
    assert not run('open', saved, '--bytes', side, code=2)
    assert not run('open', source, '--bytes', '', code=2)
    assert not run('import-xml', source, '', code=2)

    inputs = [(saved, with_bytes), (source, xml)]
    for i, gzf in enumerate(packed):
        local = root / f'archive-{i}.GzF'
        local.write_bytes(gzf.read_bytes())
        inputs.append((local, run('import-gzf', local)))
    pages = []
    for path, project in inputs:
        out = root / 'conversion.json'
        out.write_bytes(project)
        page = run('open', path)
        assert page == run('workbench', out)
        assert b"<div hidden id='payload'>" + base64.b64encode(project) + b'</div>' in page
        pages.append(page)

    broken = root / 'bad.gzf'
    broken.write_bytes(b'not a packed program')
    unknown = root / 'unknown.dat'
    unknown.write_bytes(with_bytes)
    link = root / 'link.json'
    link.symlink_to(saved)
    assert not run('open', broken, code=1)
    assert not run('open', unknown, code=1)
    assert not run('open', link, code=2)
    directory = root / 'collection'
    paths = [p for p, _ in inputs] + [broken, unknown, link, directory / '1.json', source]
    manifest = run('batch', 'load', directory, *paths, code=1)
    assert manifest == (directory / 'index.json').read_bytes()
    index = json.loads(manifest)
    assert index['mode'] == 'load' and index['failed'] == 4
    assert [i['ok'] for i in index['items']] == [True] * len(inputs) + [False] * 4 + [True]
    assert not run('batch', 'load', directory, saved, code=2)
    bundle = root / 'collection.bundle'
    restored = root / 'restored'
    run('bundle', 'pack', directory, bundle)
    run('bundle', 'unpack', bundle, restored)
    assert json.loads((restored / 'index.json').read_bytes())['mode'] == 'load'
    for folder in [directory, restored]:
        for pos, (_, project) in enumerate(inputs, 1):
            assert (folder / f'{pos}.json').read_bytes() == project
            assert (folder / f'{pos}.html').read_bytes() == pages[pos - 1]
        for pos in range(len(inputs) + 1, len(paths)):
            assert not (folder / f'{pos}.json').exists() and not (folder / f'{pos}.html').exists()
        assert (folder / f'{len(paths)}.json').read_bytes() == xml
    print(f'{len(inputs)} direct imports match two-step workbenches. Four input failures isolated. Mixed bundle restored.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('packed', type=Path, nargs='*')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.binary.resolve(), Path(tmp), args.packed)
