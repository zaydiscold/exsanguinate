"""Compare merge actions against the live Ghidra action dispatcher, with isolated replays."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import zip_longest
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

ROOT = oracle.ROOT
CPP = Path(oracle.GHIDRA) / 'Ghidra/Features/Decompiler/src/decompile/cpp'
WORK = ROOT / 'build/lanes/dmerge'
JUDGE = WORK / 'judge'
RUN = WORK / 'run'
STAGES = 'pipeline assignhigh mergerequired markexplicit markimplied mergemultientry mergecopy dominantcopy markindirectonly mergeadjacent mergetype hideshadow copymarker mapglobals namevars restructure_varnode'.split()


def build_judge():
    WORK.mkdir(parents=True, exist_ok=True)
    src = ROOT / 'harness/dmerge_judge.cc'
    objects = sorted(p for p in (ROOT / 'build/oracle/obj').glob('*.o') if p.name not in ('consolemain.o', 'action.o'))
    if not objects:
        raise RuntimeError('Build the oracle first')
    source = (CPP / 'action.cc').read_text()
    marker = 'res = apply(data);'
    assert source.count(marker) == 1
    source = source.replace(marker, 'dm::hook(data,getName(),true); res = apply(data); dm::hook(data,getName(),false);')
    combined = src.read_text() + '\n' + source
    subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__', '-DOPACTION_DEBUG',
                    '-fno-access-control', '-I', CPP, '-x', 'c++', '-', '-x', 'none', *objects, '-lz', '-o', JUDGE],
                   input=combined.encode(), check=True)


EVENTS = """cache_hit cover_blocked call_blocked inflate_blocked type_lock tied_address incompatible_input_or_partial
group_conflict symbol_conflict name_lock different_type illegal_input isolated speculative_excluded same_high
speculative_merge required_merge opcode_accepted adjacent_accepted linear_accepted multi_conflict multi_merge
trim_allocated read_snipped address_merge address_group input_trim output_trim marker_merge interference_snipped
forced_direct forced_after_snip forced_trim partial_rejected partial_group explicit multiplier store_alias load_crosses_call
implied indirect_only hide_shadow dominant_removed redundant_copy internal_copy unused_shadow internal_piece""".split()


def differences(expected, actual):
    return [(i, a, b) for i, (a, b) in enumerate(zip_longest(expected, actual)) if a != b]


def compare(rows, exercise=False):
    source, expected = zip(*(line[3:].split('|', 1) for line in rows))
    proc = subprocess.run([RUN], input='\n'.join(source) + '\n', capture_output=True, text=True, timeout=35)
    if proc.returncode:
        if len(rows) > 1:
            mid = len(rows)//2
            a, ca = compare(rows[:mid])
            b, cb = compare(rows[mid:])
            return a+b, ca+cb
        return [f'run failed {proc.returncode} {proc.stderr[:160]}'], Counter()
    actual = proc.stdout.splitlines()
    counts = actual.pop().split()
    assert counts[0] == 'COUNTS' and len(actual) == len(expected)
    if exercise:
        control = list(actual)
        changed = control.copy()
        for i, prefix in enumerate(('H', 'V', 'O')):
            fields = changed[i].split(' ')
            j = next(j for j, word in enumerate(fields) if word.startswith(prefix))
            fields[j] = prefix + '999999' + fields[j][1:]
            changed[i] = ' '.join(fields)
        assert [i for i, _, _ in differences(control, changed)] == [0, 1, 2]
    result = [''] * len(actual)
    for i, a, b in differences(expected, actual):
        word = next(((x, y) for x, y in zip_longest(a.split(), b.split()) if x != y), (a, b))
        result[i] = f'expected {str(word[0])[:130]} got {str(word[1])[:130]}'
    return result, Counter(dict(zip(EVENTS, map(int, counts[1:]))))


def generated(job):
    first, count, stage, exercise = job
    proc = subprocess.run([JUDGE, oracle.HOME, str(first), str(count), str(stage)], capture_output=True, text=True, timeout=35)
    if proc.returncode:
        raise RuntimeError(f'generated {first} {count} failed {proc.returncode} {proc.stderr[:300]}')
    rows = [line for line in proc.stdout.splitlines() if line.startswith('DM ')]
    assert len(rows) == count
    diff, counts = compare(rows, exercise)
    return [(stage, f'seed={first+i}', err) for i, err in enumerate(diff)], counts


def fixture(job):
    from slot import slot
    path, name, stage = job
    with slot('ghidra'):
        parts = oracle.run(path, name, ['decompile'])
    rows = {int(line.split(' ', 2)[1]): line for _, lines in parts for line in lines if line.startswith('DM ')}
    wanted = [stage] if stage else list(range(1, 13))
    found = [i for i in wanted if i in rows]
    errors, counts = compare([rows[i] for i in found]) if found else ([], Counter())
    by_stage = dict(zip(found, errors))
    return [(i, f'{path.name} {name}', by_stage.get(i, 'missing action')) for i in wanted], counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--count', type=int, default=20000)
    parser.add_argument('--fixtures', action='store_true')
    parser.add_argument('--stage', choices=STAGES, default='pipeline')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--first', type=int, default=0)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--show', type=int, default=3)
    parser.add_argument('files', nargs='*')
    args = parser.parse_args()
    if args.build or not JUDGE.exists() or JUDGE.stat().st_mtime < (ROOT / 'harness/dmerge_judge.cc').stat().st_mtime:
        build_judge()
    if args.build or not RUN.exists() or any(p.stat().st_mtime > RUN.stat().st_mtime for p in (ROOT / 'source/pkg/dmerge').glob('*.blood')):
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dmerge', 'run', 'dmerge.main', RUN], cwd=ROOT, check=True)
    oracle.JUDGE = JUDGE
    stage = STAGES.index(args.stage)
    start = time.monotonic()
    events, tests, failures = Counter(), Counter(), Counter()
    if args.self_test:
        generated((args.first, 4, 0, True))
        print('Corruptions detected at exactly rows 0, 1 and 2 (representative, varnode, operation)')
    jobs = [(args.first+i, min(500, args.count-i), stage, False) for i in range(0, args.count, 500)]
    paths = [oracle.FIXTURES / p for p in args.files] or sorted(oracle.FIXTURES.glob('*.xml'))
    real = [(path, name, stage) for path in paths for name in functions(ET.parse(path))] if args.fixtures or args.files else []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for title, fn, work in [('generated', generated, jobs), ('real', fixture, real)]:
            for lines, counts in pool.map(fn, work):
                events.update(counts)
                for index, key, err in lines:
                    kind = title, STAGES[index]
                    tests[kind] += 1
                    if err:
                        failures[kind] += 1
                        if failures[kind] <= args.show:
                            print(*kind, key, err, flush=True)
    for k, n in tests.items():
        print(*k, n, 'tested', n-failures[k], 'exact', failures[k], 'different')
    print(' '.join(f'{k}={events[k]}' for k in EVENTS))
    print(f'{time.monotonic()-start:.2f} seconds')
    return int(bool(failures) or not tests)


if __name__ == '__main__':
    sys.exit(main())
