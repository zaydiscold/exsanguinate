"""Byte comparisons against the stock print C command. Run with python3 -I."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle
from dcore_check import functions
from heldout_check import CLANG, LLVM, macho_text
from slot import slot

ROOT = oracle.ROOT
WORK = ROOT / 'build/lanes/dprint'
JUDGE = WORK / 'judge'
PRINT = WORK / 'print'
CPP = oracle.FIXTURES.parent / 'cpp'
SOURCES = ROOT / 'build/parallel/bench/source'
ARCH = {'x86_64': 'x86:LE:64:default:gcc', 'arm64': 'AARCH64:LE:64:v8A:default'}
NAMES = dict(enumerate('basic graph copy goto multi-goto list condition if while-do do-while switch infinite'.split(), 75))
NAMES.update(enumerate(('namespace', 'prototype-type', 'comment', 'string', 'equate', 'enum', 'character',
                        'implied-field', 'negate-token', 'address-of-cast', 'subpiece-field', 'subpiece-cast',
                        'subpiece-functional', 'spacebase', 'array-ptrsub', 'struct-ptrsub', 'union-ptrsub',
                        'relative-ptrsub', 'array-access', 'dereference', 'functional-extension', 'hidden-extension',
                        'extension-cast', 'constructor', 'label', 'comma-condition', 'else-if', 'else-brace',
                        'overflow-loop', 'for', 'initializer', 'default'), 90))


def build():
    WORK.mkdir(exist_ok=True, parents=True)
    objects = sorted(x for x in (ROOT / 'build/oracle/obj').glob('*.o') if x.name != 'consolemain.o')
    source = ROOT / 'harness/dprint_judge.cc'
    if not JUDGE.exists() or any(x.stat().st_mtime > JUDGE.stat().st_mtime for x in [source, *objects]):
        subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__',
                        '-DOPACTION_DEBUG', f'-I{CPP}', source, *objects, '-lz', '-o', JUDGE], check=True)
    if not PRINT.exists() or any(x.stat().st_mtime > PRINT.stat().st_mtime
                                 for x in (ROOT / 'source/pkg/dprint').glob('*.blood')):
        subprocess.run([sys.executable, '-I', ROOT / 'harness/lane.py', 'dprint', 'run',
                        'dprint.main', PRINT], check=True, cwd=ROOT)


@dataclass
class Result:
    key: str
    expected: bytes
    actual: bytes


def compare(rows):
    return {r.key for r in rows if r.expected != r.actual}


def self_test(rows):
    sample = [Result(r.key, r.expected, r.expected) for r in rows[:7]]
    if len(sample) < 3:
        raise ValueError('need three independent outputs')
    selected = [sample[0], sample[len(sample)//2], sample[-1]]
    selected[0].actual = b' ' + selected[0].actual
    selected[1].actual = selected[1].actual.replace(b'(', b'[', 1)
    selected[2].actual = selected[2].actual[:-1]
    found = compare(sample)
    if found != {s.key for s in selected}:
        raise AssertionError(found)
    print('deliberate differences', len(found), sorted(found))


def batch(path, calls):
    commands = [f'load test file {path}']
    for _, setup in calls:
        commands.extend([*setup, 'decompile', 'snapshot', 'print C'])
    with slot('ghidra'), tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out:
        inp.write(('\n'.join([*commands, 'quit']) + '\n').encode())
        inp.seek(0)
        proc = subprocess.run([JUDGE], stdin=inp, stdout=out, stderr=subprocess.PIPE,
                              timeout=60, env=dict(os.environ, SLEIGHHOME=oracle.HOME))
        out.seek(0)
        data = out.read()
    chunks = data.split(b'[decomp]> ')
    prints = [x[len(b'print C\n'):] for x in chunks if x.startswith(b'print C\n')]
    snapshots = [x[len(b'snapshot\nDPRINT '):-1] for x in chunks if x.startswith(b'snapshot\nDPRINT ')]
    if proc.returncode or len(prints) != len(calls) or len(snapshots) != len(calls):
        raise RuntimeError((path.name, len(calls), proc.returncode, len(prints), len(snapshots),
                            proc.stderr[-400:], [x[:180] for x in chunks if x.startswith(b'snapshot\n')
                                                 and not x.startswith(b'snapshot\nDPRINT ')][:5], data[-240:]))
    payload = bytearray()
    for (_, setup), state, c in zip(calls, snapshots, prints):
        if not c.startswith(b'\n') or not c.endswith(b'}\n'):
            raise RuntimeError((path.name, c[:300]))
        payload.extend(b'1 ' if 'option integerformat dec' in setup else b'0 ')
        payload.extend(state)
        payload.extend(b'\n')
    proc = subprocess.run([PRINT], input=payload, capture_output=True, timeout=45)
    lines = proc.stdout.splitlines()
    if proc.returncode or len(lines) != len(calls)+1 or not lines[-1].startswith(b'HITS'):
        raise RuntimeError((path.name, [c[0] for c in calls][:2], proc.returncode,
                            proc.stderr[:500], proc.stdout[-200:]))
    rows = [Result(key, expected, bytes.fromhex(got.decode())) for (key, _), expected, got
            in zip(calls, prints, lines)]
    return rows, set(map(int, lines[-1].split()[1:]))


def fixture(task):
    path, name = task
    return batch(path, [(path.name + '/' + name, oracle.setup(path, name))])


def cause(row):
    if row.actual.startswith(b'ERROR'):
        return row.actual.decode()
    if row.actual.split() == row.expected.split():
        return 'layout'
    pos = next((i for i, (a, b) in enumerate(zip(row.expected, row.actual)) if a != b),
               min(len(row.expected), len(row.actual)))
    if b'/*' in row.expected[max(0, pos-100):pos+5]:
        return 'comment'
    if pos < row.expected.find(b'{'):
        return 'prototype'
    return 'expression or statement'


def report(group, parts, hits, verbose):
    rows = []
    for chunk, seen in parts:
        rows.extend(chunk)
        hits.update(seen)
    bad = compare(rows)
    if len({r.key for r in rows}) != len(rows):
        raise AssertionError('duplicate key')
    problems = Counter(cause(r) for r in rows if r.key in bad)
    print(group, len(rows)-len(bad), '/', len(rows), 'exact', dict(problems), flush=True)
    for r in rows:
        if r.key not in bad:
            continue
        pos = next((i for i, (a, b) in enumerate(zip(r.expected, r.actual)) if a != b),
                   min(len(r.expected), len(r.actual)))
        print(r.key, cause(r), 'byte', pos, repr(r.expected[max(pos-40, 0):pos+75]),
              'got', repr(r.actual[max(pos-40, 0):pos+75]))
        if verbose:
            print(repr(r.expected), repr(r.actual))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', action='store_true', help='only the fixture set')
    parser.add_argument('--only', help='filter fixture keys')
    parser.add_argument('--verbose', action='store_true')
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args()
    start = time.monotonic()
    build()
    tasks = [(p, n) for p in sorted(oracle.FIXTURES.glob('*.xml')) for n in functions(ET.parse(p))
             if not args.only or args.only in p.name + '/' + n]
    if not args.only and len(tasks) != 158:
        raise AssertionError(len(tasks))
    hits = set()
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = report('fixtures', pool.map(fixture, tasks), hits, args.verbose)
        print('fixture processors', dict(Counter(ET.parse(p).find('binaryimage').get('arch').split(':')[0]
                                                 for p, _ in tasks)))
        if len(rows) >= 3:
            self_test(rows)
    opcodes = {int(code): name for name, code in re.findall(r'CPUI_(\w+)\s*=\s*(\d+)', (CPP/'opcodes.hh').read_text())
               if int(code) < 74}
    print('unreached opcode handlers', [opcodes[i] for i in sorted(opcodes) if i not in hits])
    print('unreached branches', [name for i, name in NAMES.items() if i not in hits])
    print('elapsed %.2fs' % (time.monotonic() - start))
    return int(bool(compare(rows)))


if __name__ == '__main__':
    sys.exit(main())
