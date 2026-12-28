"""Compare graph edits from coreaction.cc and blockaction.cc against Ghidra."""
import argparse
from collections import Counter, defaultdict
from itertools import zip_longest
import json
import os
from pathlib import Path
import shutil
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
WORK = ROOT / 'build/lanes/dact'
JUDGE = WORK / 'judge'
BLOOD = WORK / 'run'
DRIVER = ROOT / 'harness/dact_judge.cc'
CONSOLE = CPP / 'consolemain.cc'
ACTION = CPP / 'action.cc'
ACTIONS = ("redundbranch", "donothing", "condconst", "lanedivide", "determinedbranch",
           "returnsplit", "nodejoin", "stop")


def build_judge():
    obj_dir = ROOT / 'build/oracle/obj'
    objects = sorted(p for p in obj_dir.glob('*.o') if p.name not in ('consolemain.o', 'action.o'))
    if not objects:
        raise RuntimeError('Build harness/oracle_build.sh first')
    if JUDGE.exists() and all(p.stat().st_mtime_ns < JUDGE.stat().st_mtime_ns
                              for p in [DRIVER, CONSOLE, ACTION, Path(__file__), *objects]):
        return
    WORK.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix='dact-', dir=WORK) as tmp:
        src = Path(tmp) / 'action.cc'
        original = ACTION.read_text()
        marker = '      res = apply(data);'
        if original.count(marker) != 1:
            raise RuntimeError('Original Action::perform application point moved')
        src.write_text(original.replace('namespace ghidra {', '''namespace ghidra {
void dact_before(const string &, Funcdata &);
void dact_after(const string &, Funcdata &, int);''', 1).replace(marker, '''      dact_before(getName(), data);
      res = apply(data);
      dact_after(getName(), data, count - lcount);'''))
        output = Path(tmp) / 'judge'
        with slot('ghidra'):
            subprocess.run(['clang++', '-std=c++11', '-fno-access-control', '-O2', '-w', '-arch', 'arm64',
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
    prefix = b'DACT '
    for line in output.splitlines():
        if line.startswith(prefix):
            yield tuple(line[len(prefix):].split(b'\t'))


def fixture(path, name):
    command = '\n'.join([f'load test file {path}', *oracle.setup(path, name), 'trace enable', 'trace address', 'decompile', 'quit', ''])
    raw = invoke([JUDGE], command.encode())
    cases = list(captures(raw))
    if not any(row[0].startswith(b'stop ') for row in cases):
        raise RuntimeError(f'{path.name} {name} did not decompile: {raw[-512:]!r}')
    return cases


def fixtures():
    jobs = [(p, name) for p in sorted(oracle.FIXTURES.glob('*.xml')) for name in functions(ET.parse(p))]

    rows, hits, steps = defaultdict(list), Counter(), Counter()
    for path, name in jobs:
        seen = set()
        for row in fixture(path, name):
            action = row[0].split(None, 1)[0].decode()
            rows[action].append(row)
            if row[3] == b'1':
                seen.add(action)
                steps[action] += 1
        hits.update(seen)
    return len(jobs), rows, hits, steps


def generated(name, count):
    data = ''.join(f'{name} {i % 12} {i * 33461 + 421}\n' for i in range(count))
    rows = list(captures(invoke([JUDGE, 'generated', oracle.HOME], data.encode())))
    if len(rows) < count or any(not row[0].startswith(name.encode() + b' ') for row in rows):
        raise RuntimeError(f'{name} incomplete generated input')
    return rows


def differences(expected, actual):
    return [i for i, pair in enumerate(zip_longest(expected, actual)) if pair[0] != pair[1]]


def check(name, rows, plant=False):
    if not rows:
        return 0, 0, 0
    expected = [row[1] + b'\t' + row[2] for row in rows]
    actual = invoke([BLOOD], b'\n'.join(row[0] for row in rows) + b'\n').splitlines()
    diff = differences(expected, actual)
    for i in diff[:2]:
        if i >= min(len(actual), len(expected)):
            print(f'{name} expected {len(expected)} records, got {len(actual)}')
            break
        want, got = expected[i], actual[i]
        k = next((j for j, (a, b) in enumerate(zip(want, got)) if a != b), min(len(want), len(got)))
        part = slice(max(0, k-50), k+130)
        print(f'{name} row {i}, byte {k}\nexpected {want[part]!r}\nreceived {got[part]!r}', flush=True)
    if plant and not diff:
        ids = [0, len(actual)//2, len(actual)-1]
        if len(set(ids)) != 3:
            raise RuntimeError('Need three distinct cases')
        corrupt = list(actual)
        for i, old, new in zip(ids, (b' B0:', b':', b','), (b' B99:', b'9:', b',99')):
            before, after = corrupt[i].split(b'\t')
            corrupt[i] = before + b'\t' + after.replace(old, new, 1)
        if differences(expected, corrupt) != ids:
            raise RuntimeError(f'{name} failed planted differences check')
        print(f'{name} detected exactly planted rows {ids}', flush=True)
    changed = {r[0] for r in rows if r[1].split(b' ', 1)[1] != r[2].split(b' ', 1)[1]}
    misses = sum(r[1] == r[2] for r in rows)
    return len(changed), misses, len(diff)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--no-fixtures', action='store_true')
    parser.add_argument('--cases', type=int, default=2400)
    parser.add_argument('--min-changing', type=int, default=2000)
    parser.add_argument('--action', choices=ACTIONS, action='append')
    args = parser.parse_args()
    start = time.monotonic()
    if shutil.disk_usage('/').free < 12 * 1024 ** 3:
        raise SystemExit('Less than 12 GiB free')
    build_judge()
    if args.build:
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dact', 'run', 'dact.main', BLOOD],
                       cwd=ROOT, check=True)
    selected = args.action or ACTIONS
    failed = False
    # Acquire once so one busy lane cannot strand a second fixture worker.
    with slot('ghidra'):
        active = time.monotonic()
        samples = {name: generated(name, args.cases) for name in selected}
        if not args.no_fixtures:
            n, groups, hits, steps = fixtures()
    for name in selected:
        rows = samples.pop(name)
        changed, misses, diff = check(name, rows, True)
        print(f'{name} generated {changed} distinct graph changes, {misses} misses, {len(rows)} applications, '
              f'{diff} different', flush=True)
        failed |= changed < max(args.min_changing, 1) or misses == 0 or diff != 0
    if not args.no_fixtures:
        trace = json.loads((ROOT / 'docs/run/passes.json').read_text())
        coverage = {p['name']: (p['functions'], p['steps']) for p in trace['passes']}
        failed |= n != trace['functions']
        print(f'{n} fixture functions')
        for name in selected:
            rows = groups[name]
            changed, _, diff = check(name, rows)
            print(f'{name} fixtures {len(rows)} applications, {changed} distinct graph changes, '
                  f'{steps[name]} trace steps in {hits[name]} functions, {diff} different', flush=True)
            failed |= diff != 0 or (hits[name], steps[name]) != coverage.get(name, (0, 0)) or (name == 'stop' and len(rows) < n)
    end = time.monotonic()
    print(f'{end - active:.2f}s for comparisons, {end - start:.2f}s including build and queue')
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
