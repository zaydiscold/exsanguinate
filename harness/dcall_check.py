"""Compare call, stack and prototype actions against their original Ghidra implementation."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle
from dcore_check import functions
from rule_check import CPP
from slot import slot

ROOT = oracle.ROOT
WORK = ROOT / 'build/lanes/dcall'
JUDGE = WORK / 'judge'
BLOOD = WORK / 'run'
DRIVER = ROOT / 'harness/dcall_judge.cc'
CONSOLE = CPP / 'consolemain.cc'
ACTION = CPP / 'action.cc'


def build_judge():
    obj_dir = ROOT / 'build/oracle/obj'
    objects = sorted(p for p in obj_dir.glob('*.o') if p.name not in ('consolemain.o', 'action.o'))
    if not objects:
        raise RuntimeError('Build harness/oracle_build.sh first')
    if JUDGE.exists() and all(p.stat().st_mtime_ns < JUDGE.stat().st_mtime_ns
                              for p in [DRIVER, CONSOLE, ACTION, Path(__file__), *objects]):
        return
    WORK.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix='dcall-', dir=WORK) as tmp:
        src = Path(tmp) / 'action.cc'
        original = ACTION.read_text()
        marker = '      res = apply(data);'
        if original.count(marker) != 1:
            raise RuntimeError('Original Action::perform application point moved')
        src.write_text(original.replace('namespace ghidra {', '''namespace ghidra {
void dcall_before(const string &, const Funcdata &);
void dcall_after(const string &, const Funcdata &, int);''', 1).replace(marker, '''      dcall_before(getName(), data);
      res = apply(data);
      dcall_after(getName(), data, count - lcount);'''))
        output = Path(tmp) / 'judge'
        with slot('ghidra'):
            subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64',
                            '-D__TERMINAL__', '-DOPACTION_DEBUG', '-I', CPP, src,
                            DRIVER, *objects, '-lz', '-o', output], check=True)
        output.replace(JUDGE)


def invoke(argv, data, budget=30):
    with tempfile.TemporaryFile('w+b') as inp, tempfile.TemporaryFile('w+b') as out:
        inp.write(data)
        inp.seek(0)
        subprocess.run(argv, stdin=inp, stdout=out, check=True,
                       env=dict(os.environ, SLEIGHHOME=oracle.HOME), timeout=budget)
        out.seek(0)
        return out.read()


def captures(output):
    prefix = b'DCALL '
    for line in output.splitlines():
        if line.startswith(prefix):
            yield tuple(line[len(prefix):].split(b'\t'))


def fixture(path, name):
    command = '\n'.join([f'load test file {path}', *oracle.setup(path, name), 'decompile', 'quit', ''])
    raw = invoke([JUDGE], command.encode())
    cases = list(captures(raw))
    if not cases and b'Decompilation complete' not in raw:
        raise RuntimeError(f'{path.name} {name} did not decompile: {raw[-512:]!r}')
    return cases


def generate(count):
    modes = list(range(24))
    data = ''.join(f'{modes[i % len(modes)]} {i * 33461 + 421}\n' for i in range(count))
    return list(captures(invoke([JUDGE, 'generated', oracle.HOME], data.encode())))


def differences(expected, actual):
    return [i for i, (want, got) in enumerate(zip(expected, actual)) if want != got]


def check(rows, tally, details):
    if not rows:
        return [], []
    data = b'\n'.join(row[0] for row in rows) + b'\n'
    actual = invoke([BLOOD], data).splitlines()
    expected = [row[2] for row in rows]
    if len(expected) != len(actual):
        raise RuntimeError(f'Expected {len(expected)} output rows, got {len(actual)}')
    for i, (record, before, after) in enumerate(rows):
        tally['invocations'] += 1
        if before.split(b':', 2)[2] != after.split(b':', 2)[2] or after[:1] != b'0':
            tally['changed'] += 1
        if after != actual[i]:
            tally['different'] += 1
            if tally['different'] <= details:
                print(f'row {i}\nexpected {after[:300]!r}\nactual   {actual[i][:300]!r}', flush=True)
    return expected, actual


def planted(expected, actual):
    indices = sorted({0, len(expected) // 2, len(expected) - 1})
    if len(indices) != 3:
        raise RuntimeError('Need at least three exact comparisons for the corruption test')
    corrupt = actual.copy()
    first, middle, last = indices
    counter, sep, rest = corrupt[first].partition(b':')
    corrupt[first] = str(int(counter) + 1).encode() + sep + rest
    corrupt[middle] = corrupt[middle].replace(b' B0', b' B99', 1)
    corrupt[last] = corrupt[last].rsplit(b' ', 1)[0]
    control = set(differences(expected, actual))
    if control.intersection(indices):
        raise RuntimeError('Corruption test needs three successful control rows')
    detected = differences(expected, corrupt)
    if set(detected) != control.union(indices):
        raise RuntimeError(f'Corruption test expected {indices}, found {detected}')
    print(f'Corruption test detected exactly rows {indices}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--skip-build', action='store_true')
    parser.add_argument('--no-fixtures', action='store_true')
    parser.add_argument('--cases', type=int, default=4800)
    parser.add_argument('--min-changing', type=int, default=2000)
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--details', type=int, default=4)
    parser.add_argument('fixtures', nargs='*')
    args = parser.parse_args()
    start = time.monotonic()
    if not args.skip_build:
        build_judge()
    if args.build_only:
        return 0
    if not BLOOD.exists():
        parser.error('Run python3 -I harness/lane.py dcall run dcall.main build/lanes/dcall/run first')

    generated = generate(args.cases)
    gen_stats = Counter()
    expected, actual = check(generated, gen_stats, args.details)
    print(f'stackptrflow generated {dict(gen_stats)}')
    if gen_stats['invocations'] >= 3:
        planted(expected, actual)
    fixture_stats = Counter()
    jobs = []
    if not args.no_fixtures:
        paths = ([oracle.FIXTURES / name for name in args.fixtures]
                 if args.fixtures else sorted(oracle.FIXTURES.glob('*.xml')))
        jobs = [(path, name) for path in paths for name in functions(ET.parse(path))]
        def batch(group):
            with slot('ghidra'):
                return [fixture(path, name) for path, name in group]

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for cases_by_fixture in pool.map(batch, (jobs[i::args.jobs] for i in range(args.jobs))):
                fixture_stats['no_invocation'] += sum(not cases for cases in cases_by_fixture)
                check([row for cases in cases_by_fixture for row in cases], fixture_stats, args.details)
    print(f'stackptrflow fixtures {len(jobs)} functions {dict(fixture_stats)}')
    print(f'{time.monotonic() - start:.2f}s')
    return int(gen_stats['changed'] < args.min_changing or gen_stats['different'] or fixture_stats['different'])


if __name__ == '__main__':
    sys.exit(main())
