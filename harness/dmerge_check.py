"""Compare merge actions against the live Ghidra action dispatcher, with isolated replays."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import zip_longest
import json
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


def build_judge(coverage=False):
    WORK.mkdir(parents=True, exist_ok=True)
    src = ROOT / 'harness/dmerge_judge.cc'
    objects = sorted(p for p in (ROOT / 'build/oracle/obj').glob('*.o') if p.name not in ('consolemain.o', 'action.o'))
    options = []
    if coverage:
        objects = [p for p in objects if p.name != 'merge.o']
        options = ['-fprofile-instr-generate', '-fcoverage-mapping', CPP / 'merge.cc']
    if not objects:
        raise RuntimeError('Build the oracle first')
    source = (CPP / 'action.cc').read_text()
    marker = 'res = apply(data);'
    assert source.count(marker) == 1
    source = source.replace(marker, 'dm::hook(data,this,true); res = apply(data); dm::hook(data,this,false);')
    combined = src.read_text() + '\n' + source
    subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__', '-DOPACTION_DEBUG',
                    '-fno-access-control', '-I', CPP, *options, '-x', 'c++', '-', '-x', 'none', *objects, '-lz', '-o', JUDGE],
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
        if exercise:
            raise RuntimeError("Self-test runner failed")
        if len(rows) > 1:
            mid = len(rows)//2
            a, ca = compare(rows[:mid])
            b, cb = compare(rows[mid:])
            return a+b, ca+cb
        return [f'run failed {proc.returncode} {proc.stderr[:160]}'], Counter()
    actual = proc.stdout.splitlines()
    counts = actual.pop().split()
    assert counts[0] == 'COUNTS' and len(counts) == len(EVENTS) + 1 and len(actual) == len(expected)
    if exercise:
        assert not differences(expected[:4], actual[:4])
        changed = actual[:4]
        for i, prefix in enumerate(('H', 'V', 'O')):
            fields = changed[i].split(' ')
            j = next(j for j, word in enumerate(fields) if word.startswith(prefix) and (prefix != 'O' or ',' in word))
            record = fields[j][1:].split('.')
            slot = {'H': 0, 'V': 1, 'O': -1}[prefix]
            if prefix == 'O':
                edge = fields[j].split(',')
                edge[-1] = str(int(edge[-1]) + 1)
                fields[j] = ','.join(edge)
            else:
                record[slot] = str(int(record[slot]) ^ (1 if prefix == 'H' else 128))
                fields[j] = prefix + '.'.join(record)
            changed[i] = ' '.join(fields)
        assert [i for i, _, _ in differences(expected[:4], changed)] == [0, 1, 2]
        print('Corruptions detected at exactly rows 0, 1 and 2 (name representative, varnode mark, input edge)')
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
    wanted = [stage] if stage else list(range(1, 16))
    rows = [(int(line.split(' ', 2)[1]), line) for _, lines in parts for line in lines if line.startswith('DM ')]
    rows = [(i, line) for i, line in rows if i in wanted]
    errors, counts = compare([line for _, line in rows]) if rows else ([], Counter())
    result = [(i, f'{path.name} {name} #{j}', err) for j, ((i, _), err) in enumerate(zip(rows, errors))]
    result += [(i, f'{path.name} {name}', 'missing action') for i in wanted if not any(k == i for k, _ in rows)]
    return result, counts


def report_coverage(folder):
    profile = Path(folder) / 'merged.profdata'
    subprocess.run(['xcrun', 'llvm-profdata', 'merge', '-sparse', *Path(folder).glob('*.profraw'), '-o', profile], check=True)
    command = ['xcrun', 'llvm-cov', 'export', JUDGE, '-instr-profile', profile, str(CPP / 'merge.cc')]
    data = json.loads(subprocess.check_output(command))['data'][0]
    rows = next(x for x in data['files'] if x['filename'].endswith('/merge.cc'))['branches']
    source = (CPP / 'merge.cc').read_text().splitlines()
    output = WORK / 'branches.tsv'
    with output.open('w') as f:
        print('line', 'column', 'true', 'false', 'expression', sep='\t', file=f)
        for line, col, end, last, yes, no, *_ in rows:
            text = source[line-1][col-1:last-1] if end == line else source[line-1][col-1:]
            print(line, col, yes, no, text.strip(), sep='\t', file=f)
    hit = sum(int(r[4] > 0) + int(r[5] > 0) for r in rows)
    print(f'merge.cc {hit}/{2*len(rows)} branch outcomes reached, counts in {output}')
    assert rows


def main():
    global JUDGE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--coverage', action='store_true')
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
    if args.coverage:
        JUDGE = WORK / 'coverage-judge'
        profiles = tempfile.TemporaryDirectory()
        os.environ['LLVM_PROFILE_FILE'] = profiles.name + '/%p.profraw'
    deps = [Path(__file__), ROOT / 'harness/dmerge_judge.cc', CPP / 'action.cc', CPP / 'merge.cc',
            *(ROOT / 'build/oracle/obj').glob('*.o')]
    if args.build or not JUDGE.exists() or any(p.stat().st_mtime > JUDGE.stat().st_mtime for p in deps):
        build_judge(args.coverage)
    sources = (p for pkg in ['dmerge', 'dcore', 'dtypes', 'sleigh'] for p in (ROOT / 'source/pkg' / pkg).glob('*.blood'))
    if args.build or not RUN.exists() or any(p.stat().st_mtime > RUN.stat().st_mtime for p in sources):
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dmerge', 'run', 'dmerge.main', RUN], cwd=ROOT, check=True)
    oracle.JUDGE = JUDGE
    stage = STAGES.index(args.stage)
    start = time.monotonic()
    events, tests, failures = Counter(), Counter(), Counter()
    if args.self_test and (args.count < 4 or stage):
        parser.error('--self-test needs at least four generated pipeline cases')
    stages = [stage] if stage else [0, 13, 14, 15]
    jobs = [(args.first+i, min(500, args.count-i), index, args.self_test and i == index == 0)
            for index in stages for i in range(0, args.count, 500)]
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
    if args.coverage:
        with (WORK / 'events.tsv').open('w') as f:
            print('event', 'count', sep='\t', file=f)
            for name in EVENTS:
                print(name, events[name], sep='\t', file=f)
        report_coverage(profiles.name)
        profiles.cleanup()
    print(f'{len(real)} fixture functions, {time.monotonic()-start:.2f} seconds')
    return int(bool(failures) or not tests)


if __name__ == '__main__':
    sys.exit(main())
