"""Check native final actions and printing from the startcleanup boundary."""
import argparse
import collections
import concurrent.futures
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle
from dcore_check import functions
from dcall_check import spec_args
from slot import slot

ROOT = oracle.ROOT
CPP = oracle.FIXTURES.parent / 'cpp'
WORK = ROOT / 'build/lanes/dfinal'
RUN = WORK / 'run'
JUDGE = WORK / 'judge'


def compile_judge():
    src = (ROOT / 'harness/dmerge_judge.cc').read_text().split('  void dump(Funcdata &fd,ostream &s) {')[0]
    src = src.replace('if(stage>=13) readSymbols', 'readSymbols') + '};\n}\n'
    src += (ROOT / 'harness/dfinal_judge.cc').read_text()
    objects = sorted(p for p in (ROOT / 'build/oracle/obj').glob('*.o') if p.name != 'consolemain.o')
    subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__',
                    '-DOPACTION_DEBUG', '-fno-access-control', '-I', CPP, '-x', 'c++', '-', '-x', 'none',
                    *objects, '-lz', '-o', JUDGE], input=src.encode(), check=True)


def capture(task):
    path, name, arch = task
    commands = [f'load test file {path}', *oracle.setup(path, name),
                'break start startcleanup', 'zfinal', 'print C', 'quit', '']
    with slot('ghidra'), tempfile.TemporaryFile() as temp:
        proc = subprocess.run([JUDGE], input='\n'.join(commands).encode(), env=dict(os.environ, SLEIGHHOME=str(oracle.HOME)),
                              stdout=temp, stderr=subprocess.STDOUT, timeout=60)
        temp.seek(0)
        raw = temp.read()
    state = re.search(rb'^START (.*)$', raw, re.M)
    expected = raw.split(b'[decomp]> print C\n')[-1].split(b'[decomp]> ')[0]
    if proc.returncode or not state or not expected.endswith(b'}\n'):
        raise RuntimeError((task, proc.returncode, raw[:400], raw[-300:]))
    return state[1], expected



def fixtures(reuse=False):
    tasks = [(p, n, tree.find('.//binaryimage').get('arch')) for p in sorted(oracle.FIXTURES.glob('*.xml'))
             for tree in [ET.parse(p)] for n in functions(tree)]
    assert len(tasks) == 158
    rows = {}
    for path, name, arch in tasks:
        key = path.stem + '.' + name
        record = WORK / (key + '.state')
        result = WORK / (key + '.c')
        if not reuse or not record.exists():
            graph, expected = capture((path, name, arch))
            record.write_bytes(graph)
            result.write_bytes(expected)
        decimal = b'1 ' if 'option integerformat dec' in oracle.setup(path, name) else b'0 '
        rows[key] = (arch, decimal + record.read_bytes(), result.read_bytes())
    assert len(rows) == len(tasks)
    return rows



def native(rows):
    groups = collections.defaultdict(list)
    for key, (arch, _, _) in rows.items():
        groups[arch].append(key)

    def batch(arch, keys):
        raw = b''.join(rows[k][1] + b'\n' for k in keys)
        p = subprocess.run([RUN, *spec_args(arch)], input=raw, capture_output=True, timeout=60)
        lines = p.stdout.splitlines()
        if p.returncode or len(lines) != len(keys):
            if len(keys) > 1:
                mid = len(keys) // 2
                return batch(arch, keys[:mid]) | batch(arch, keys[mid:])
            return {keys[0]: b'ERROR runner ' + str(p.returncode).encode() + b' ' + p.stderr[:150]}
        return {k: bytes.fromhex(line.decode()) for k, line in zip(keys, lines)}

    result = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        for part in executor.map(lambda pair: batch(*pair), groups.items()):
            result.update(part)
    return result


def differences(rows, results):
    assert rows.keys() == results.keys()
    return {k for k, (_, _, expected) in rows.items() if results[k] != expected}


def check(rows, results):
    bad = differences(rows, results)
    good = sorted(rows.keys() - bad)
    print(f'byte exact {len(good)}/{len(rows)}')
    causes = collections.Counter()
    for k in sorted(bad):
        got = results[k]
        expected = rows[k][2]
        (WORK / (k + '.actual')).write_bytes(got)
        pos = next((i for i, (x, y) in enumerate(zip(expected, got)) if x != y), min(len(expected), len(got)))
        cause = got[:100].decode(errors='replace') if got.startswith(b'ERROR') else 'C text'
        causes[cause] += 1
        print(k, pos, 'expected', repr(expected[pos:pos+70]), 'actual', repr(got[pos:pos+70]))
    print(causes)
    if len(good) >= 3:
        trial = dict(results)
        for k in good[:3]:
            trial[k] = trial[k][:-1] + b'!'
        assert differences(rows, trial) == bad | set(good[:3])
        print('planted mismatches detected exactly', *good[:3])
    return int(bool(bad))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--reuse', action='store_true', help='debug an existing capture and runner')
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    if not args.reuse:
        compile_judge()
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dfinal', 'run', 'dfinal.main', RUN],
                       cwd=ROOT, check=True)
    rows = fixtures(args.reuse)
    return check(rows, native(rows))


if __name__ == '__main__':
    sys.exit(main())

