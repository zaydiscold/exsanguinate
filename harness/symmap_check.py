"""macOS integration check. Pass --ghidra to compare the installed System.Map script."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
exe = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir=root/'build') as tmp:
    d = Path(tmp)

    def run(*args, ok=True):
        p = subprocess.run(args, cwd=d, capture_output=True, text=True)
        assert (p.returncode == 0) == ok, (args, p.stderr, p.stdout[-1000:])
        if not ok:
            assert not p.stdout
        return p.stdout

    def sym(*args, **kwargs):
        return run(exe, 'symmap', *args, **kwargs)

    (d/'sample.c').write_text('int x=1; int foo(void){return x;} int main(void){return foo();}\n')
    run('clang', 'sample.c', '-Wl,-map,sample.map', '-o', 'sample')
    nm = {name: int(a, 16) for a, name in re.findall(
        r'(?m)^([0-9a-fA-F]+) \w (_foo|_main|_x)$', run('nm', 'sample'))}
    assert len(nm) == 3
    original = json.loads(run(exe, 'analyze', 'sample'))
    original['extra'] = {'nested': ['quote"', 123, None]}
    (d/'p').write_text(json.dumps(original))
    (d/'broken.map').write_text('# Symbols:\n0x1234 rubbish [ 1] _fake\n')
    sym('import', 'p', 'ld64', 'broken.map', ok=False)
    linked = sym('import', 'p', 'ld64', 'sample.map')
    (d/'q').write_text(linked)
    saved = json.loads(linked)
    assert saved.pop('labels')[0]['name'] == '_x' and saved == original
    exported = sym('export', 'q')
    assert {n: int(a, 16) for n, a, k in map(str.split, exported.splitlines())} == nm
    assert exported.count(' f\n') == 2
    (d/'ascii').write_text(exported)
    assert sym('import', 'q', 'ascii', 'ascii') == linked
    (d/'ascii').write_text(f'alias ram:{nm["_foo"]:x} f\r\nalias 0x{nm["_foo"]:x}\nnew 1234 f\n')
    aliases = json.loads(sym('import', 'q', 'ascii', 'ascii'))
    assert aliases['functions'] == original['functions']
    assert [x['name'] for x in aliases['labels']] == ['_x', 'alias', 'new']
    for bad in ['ok 12 l\nbad xyz f', 'wrong stack:12 l', 'bad 10000000000000000 l']:
        (d/'ascii').write_text(bad)
        sym('import', 'q', 'ascii', 'ascii', ok=False)
    (d/'sys').write_text(f'{nm["_foo"]:x} D judge_one\n{nm["_main"]:x} judge_two\n{nm["_x"]:x} judge_data [mod]\n')
    rows = json.loads(sym('import', 'p', 'system', 'sys'))['labels']
    actual = {(int(r['address'], 16), r['name']) for r in rows}
    assert len(actual) == 3
    print('ld64/nm 3/3, ASCII replay, aliases, metadata and invalid input passed')
    if '--ghidra' in sys.argv:
        (d/'scripts').mkdir()
        shutil.copy(root/'harness/symmapDump.java', d/'scripts')
        log = run(sys.executable, root/'harness/slot.py', 'ghidra', '--', 'analyzeHeadless',
                  d, 'Judge', '-import', d/'sample', '-noanalysis', '-scriptPath', d/'scripts',
                  '-postScript', 'LinuxSystemMapImportScript.java', d/'sys',
                  '-postScript', 'symmapDump.java', '-deleteProject')
        expected = {(int(a, 16), n) for a, n in re.findall(r'SYMMAP ([0-9a-f]+) (\S+)', log)}
        assert expected == actual, (expected, actual, log[-1500:])
        print('Ghidra System.map 3/3')
