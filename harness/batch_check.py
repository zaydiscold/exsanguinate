"""Compare native batches with single commands and optionally a real headless project."""

import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = """import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

public class BatchRecords extends GhidraScript {
    @Override
    public void run() throws Exception {
        StringBuilder report = new StringBuilder();
        report.append(currentProgram.getName()).append('|').append(currentProgram.getLanguageID()).append('|');
        for (Instruction i : currentProgram.getListing().getInstructions(true)) {
            report.append(i.getAddress().getOffset()).append(':').append(i.getLength()).append(',');
        }
        report.append('|');
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            report.append(f.getEntryPoint().getOffset()).append(',');
        }
        println("BATCH_RECORD=" + report);
    }
}
"""


def elf(path, machine, code):
    """One executable segment containing a function returning seven. Never run it."""
    pc = 0x401000
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', 2, machine, 1, pc,
                         64, 0, 0, 64, 56, 1, 64, 0, 0)
    segment = struct.pack('<IIQQQQQQ', 1, 5, 4096, pc, pc, len(code), len(code), 4096)
    path.write_bytes((header + segment).ljust(4096, b'\0') + code)


def run(command, code=0, *, timing=None, ghidra=False, **kwargs):
    measure = timing and sys.platform == 'darwin'
    if measure:
        command = ['/usr/bin/time', '-l', *command]
    if ghidra:
        command = [sys.executable, '-B', ROOT / 'harness/slot.py', 'ghidra', '--', *command]
    proc = subprocess.run(command, capture_output=True, timeout=240 if ghidra else 60, **kwargs)
    log = (proc.stdout + proc.stderr).decode(errors='replace')
    if proc.returncode != code:
        raise RuntimeError(f'{command} expected {code}, got {proc.returncode}\n{log[-3000:]}')
    if measure:
        wall = re.search(r'([\d.]+) real\s+', log)
        rss = re.search(r'(\d+)\s+maximum resident set size', log)
        print(f'{timing}: {wall[1]} s, {rss[1]} bytes max RSS')
    if code == 2:
        assert not proc.stdout and proc.stderr, command
    return log if ghidra else proc.stdout


def batch(sang, out, paths, success, *, processors=None, **kwargs):
    mode = 'import' if processors else 'process'
    args = [sang, 'batch', mode, out]
    if processors:
        args.append(processors)
    result = run([*args, *paths], 0 if all(success) else 1, **kwargs)
    assert result == (out / 'index.json').read_bytes()
    index = json.loads(result)
    assert index['exsanguinate_batch'] == 1 and index['mode'] == mode
    assert index['total'] == len(index['items']) == len(paths) == len(success)
    assert index['succeeded'] == sum(success) and index['failed'] == len(paths) - sum(success)
    assert not (out.stat().st_mode & 0o077)
    names = {'index.json'}
    if any(success):
        import base64
        names.add('index.html')
        home = (out / 'index.html').read_bytes()
        encoded = re.search(rb"<div hidden id='projects'>([a-zA-Z0-9+/=]+)</div>", home)
        assert encoded and base64.b64decode(encoded[1], validate=True) == result
        assert b"Content-Security-Policy" in home and b"script-src 'sha256-" in home
    saved = []
    for n, (row, path, ok) in enumerate(zip(index['items'], paths, success), 1):
        assert (row['id'], row['input']) == (n, str(path)) and row['ok'] is ok, row
        if not ok:
            assert row['snapshot'] is row['workbench'] is None and row['error'], row
            continue
        assert row['error'] is None
        assert row['snapshot'] == f'{n}.json' and row['workbench'] == f'{n}.html'
        names.update([row['snapshot'], row['workbench']])
        snapshot = out / row['snapshot']
        html = (out / row['workbench']).read_bytes()
        if processors:
            assert snapshot.read_bytes() == run([sang, 'snapshot', path, processors])
            assert html == run([sang, 'open', path, processors])
        else:
            assert snapshot.read_bytes() == path.read_bytes()
        assert html == run([sang, 'workbench', snapshot])
        project = json.loads(snapshot.read_bytes())
        for key in ('format', 'processor', 'language'):
            assert row[key] == project.get(key, '')
        for key in ('functions', 'comments', 'bookmarks'):
            assert row[key] == len(project.get(key, []))
        saved.append(snapshot)
    assert {p.name for p in out.iterdir()} == names
    return saved


def record(name, path):
    doc = json.loads(path.read_bytes())
    insns = ''.join(f"{int(i['address'], 16)}:{i['length']}," for i in doc['instructions'])
    entries = ''.join(f"{int(f['address'], 16)}," for f in doc['functions'] if not f['import'])
    assert insns and entries
    return f"{name}|{doc['language']}|{insns}|{entries}"


def headless(work, samples, imported, processed):
    project, scripts = work / 'ghproj', work / 'scripts'
    project.mkdir()
    scripts.mkdir()
    (scripts / 'BatchRecords.java').write_text(SCRIPT)
    names = [samples[0].name, samples[2].name]
    for mode, options, snapshots in [('import', ['-import', *samples], imported),
                                     ('process', ['-process', '-readOnly', '-noanalysis'], processed)]:
        log = run(['analyzeHeadless', project, 'BatchCheck', *options, '-max-cpu', '1',
                   '-scriptPath', scripts, '-postScript', 'BatchRecords.java'],
                  timing=f'Ghidra {mode}', ghidra=True)
        if mode == 'import':
            failures = re.findall(r'REPORT: Import failed for file: [^\n]+/(\S+)', log)
            assert failures == [samples[1].name] and log.count('REPORT: Save succeeded for:') == 2, log[-3000:]
        actual = re.findall(r'BatchRecords.java> BATCH_RECORD=(\S+)', log)
        expected = [record(name, path) for name, path in zip(names, snapshots)]
        assert sorted(actual) == sorted(expected), (mode, actual, expected, log[-2000:])
        print(f'Ghidra {mode}: {len(actual)} matched', *actual)


def limit_writes():
    import resource
    import signal
    resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)


def safety(sang, processors, work, saved):
    odd = work / 'same "name"\nλ.json'
    odd.write_bytes(b' \t' + saved.read_bytes() + b'\n')
    duplicate = work / 'elsewhere' / odd.name
    duplicate.parent.mkdir()
    duplicate.write_bytes(saved.read_bytes())
    broken = work / 'broken.json'
    broken.write_text('{"bloodwork_project":1,"functions":[{}],"strings":[]}')
    large = work / 'large'
    with large.open('wb') as stream:
        stream.truncate(16777217)
    link, fifo = work / 'link', work / 'fifo'
    link.symlink_to(saved)
    os.mkfifo(fifo)
    out = work / 'safety'
    inputs = [odd, broken, duplicate, out / '1.json', link, fifo, work, large, work / 'absent', odd]
    original = [p.read_bytes() for p in (odd, duplicate, saved)]
    batch(sang, out, inputs, [True, False, True, False, False, False, False, False, False, True])
    rows = json.loads((out / 'index.json').read_bytes())['items']
    assert rows[1]['error'].startswith('workbench:') and '16777216' in rows[7]['error']
    malformed = work / 'missing-comment-text.json'
    malformed.write_text(json.dumps(dict(json.loads(saved.read_bytes()),
                                         comments=[dict(address='0x10', type='EOL')])))
    assert not run([sang, 'workbench', malformed], 1)
    mixed = work / 'malformed-annotations'
    batch(sang, mixed, [odd, malformed, saved], [True, False, True])
    assert json.loads((mixed / 'index.json').read_bytes())['items'][1]['error'].startswith('workbench:')
    alias = work / 'alias'
    alias.symlink_to(out)
    before = {p.name: p.read_bytes() for p in out.iterdir()}
    for target in [out, alias, odd, work / 'absent' / 'nested']:
        run([sang, 'batch', 'process', target, odd], 2)
    assert {p.name: p.read_bytes() for p in out.iterdir()} == before
    assert [p.read_bytes() for p in (odd, duplicate, saved)] == original
    run([sang, 'batch'], 2)
    for args in [['import', processors], ['process'], ['unknown', odd]]:
        run([sang, 'batch', args[0], work / 'unused', *args[1:]], 2)
    assert not (work / 'unused').exists()
    too_big = work / 'too-big'
    batch(sang, too_big, [large], [False], processors=processors)
    assert '2097152' in json.loads((too_big / 'index.json').read_bytes())['items'][0]['error']
    limited = work / 'limited'
    batch(sang, limited, [saved], [False], preexec_fn=limit_writes)
    assert 'write workbench' in json.loads((limited / 'index.json').read_bytes())['items'][0]['error']
    failed_index = work / 'failed-index'
    run([sang, 'batch', 'process', failed_index, *([broken] * 40)], 2, preexec_fn=limit_writes)
    assert not list(failed_index.iterdir())
    print('Safety checks passed, including repeated names, non-files, limits, no overwrite and short writes.')


def check(sang, processors, work, reference):
    alpha, bad, beta = samples = [work / name for name in ('alpha', 'bad', 'beta')]
    elf(alpha, 62, bytes.fromhex('b807000000c3'))
    elf(beta, 183, bytes.fromhex('e0008052c0035fd6'))
    bad.write_text('bogus\n')
    imported = batch(sang, work / 'imported', samples, [True, False, True],
                     processors=processors, timing='Exsanguinate import')
    processed = batch(sang, work / 'processed', imported, [True, True], timing='Exsanguinate process')
    for source, copy in zip(imported, processed):
        assert source.with_suffix('.html').read_bytes() == copy.with_suffix('.html').read_bytes()
    print('Import 2/3, process 2/2. All saved JSON and HTML match individual commands byte-for-byte.')
    if reference:
        headless(work, samples, imported, processed)
    clean = batch(sang, work / 'clean', [beta, alpha], [True, True], processors=processors)
    assert [p.read_bytes() for p in clean] == [p.read_bytes() for p in reversed(imported)]
    batch(sang, work / 'no-catalog', [alpha], [False], processors=work / 'missing-processors')
    safety(sang, processors, work, imported[0])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sang', type=Path)
    parser.add_argument('processors', type=Path, nargs='?',
                        default=Path('/Applications/ghidra_12.0.3/Ghidra/Processors'))
    parser.add_argument('--headless', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='batch-', dir=ROOT / 'build') as tmp:
        check(args.sang.resolve(), args.processors.resolve(), Path(tmp), args.headless)
