"""Compare call, stack and prototype actions against their original Ghidra implementation."""

import argparse
from collections import Counter, defaultdict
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
from dcore_check import functions, languages
from rule_check import CPP
from slot import slot

ROOT = oracle.ROOT
WORK = ROOT / 'build/lanes/dcall'
JUDGE = WORK / 'judge'
BLOOD = WORK / 'run'
DRIVER = ROOT / 'harness/dcall_judge.cc'
CASES = ROOT / 'source/pkg/dcall/judge_cases.hh'
CONSOLE = CPP / 'consolemain.cc'
ACTION = CPP / 'action.cc'
GENERATED_ARCH = 'x86:LE:32:default:gcc'
MODES = {
    'stackptrflow': range(24),
    'shadowvar': range(500, 512),
    'multicse': range(550, 562),
    'extrapopsetup': range(600, 608),
    'constbase': range(900, 912),
    'prototypetypes': range(950, 962),
    'spacebase': range(1000, 1012),
    'varnodeprops': range(1100, 1116),
    'forcegoto': range(1200, 1212),
    'funclink': range(1300, 1312),
    'funclink_outonly': range(1350, 1362),
    'defaultparams': range(1400, 1412),
    'paramdouble': range(1450, 1462),
    'switchnorm': range(1600, 1612),
    'internalstorage': range(1700, 1712),
    'segmentize': range(1750, 1762),
    'starttypes': range(1800, 1812),
    'startcleanup': range(1850, 1862),
    'prototypewarnings': range(1900, 1912),
    'deindirect': range(1950, 1962),
    'activeparam': range(400, 412),
    'activereturn': range(800, 812),
    'inputprototype': range(100, 112),
    'outputprototype': range(200, 212),
    'normalizesetup': range(300, 312),
    'likelytrash': range(700, 712),
    'unjustparams': range(750, 762),
}


def spec_args(arch):
    processor, compiler = arch.rsplit(':', 1)
    directory, language = languages()[processor]
    choices = list(language.iter('compiler'))
    candidates = [c for c in choices if c.get('id') == compiler]
    if not candidates:
        candidates = [c for c in choices if c.get('id').startswith(compiler)]
    if not candidates and compiler == 'default':
        candidates = choices[:1]
    if len(candidates) != 1:
        raise RuntimeError(f'Could not choose compiler spec for {arch}')
    files = [directory / language.get('slafile'), directory / language.get('processorspec'),
             directory / candidates[0].get('spec')]
    truncations = [str(part) for t in language.iter('truncate_space')
                   for part in (t.get('space'), t.get('size'))]
    return [*files, *truncations]



def build_judge():
    obj_dir = ROOT / 'build/oracle/obj'
    objects = sorted(p for p in obj_dir.glob('*.o') if p.name not in ('consolemain.o', 'action.o'))
    if not objects:
        raise RuntimeError('Build harness/oracle_build.sh first')
    if JUDGE.exists() and all(p.stat().st_mtime_ns < JUDGE.stat().st_mtime_ns
                              for p in [DRIVER, CASES, CONSOLE, ACTION, Path(__file__), *objects]):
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
    prefix = b'DCALL '
    for line in output.splitlines():
        if line.startswith(prefix):
            yield tuple(line[len(prefix):].split(b'\t'))


def fixture(path, name, normalize=False):
    option = ['option setaction normalize'] if normalize else []
    command = '\n'.join([f'load test file {path}', *oracle.setup(path, name), *option, 'decompile', 'quit', ''])
    raw = invoke([JUDGE], command.encode())
    cases = list(captures(raw))
    if not cases and b'Decompilation complete' not in raw:
        raise RuntimeError(f'{path.name} {name} did not decompile: {raw[-512:]!r}')
    return cases


def generate(action, count):
    modes = list(MODES[action])
    data = ''.join(f'{modes[i % len(modes)]} {i * 33461 + 421}\n' for i in range(count))
    prefix = action.encode() + b' '
    rows = list(captures(invoke([JUDGE, 'generated', oracle.HOME], data.encode())))
    if len(rows) < count or any(not row[0].startswith(prefix) for row in rows):
        raise RuntimeError(f'{action} did not emit the requested generated rows')
    return rows


def differences(expected, actual):
    return [i for i, (want, got) in enumerate(zip(expected, actual)) if want != got]


def check(action, rows, tally, details, arch=None):
    if not rows:
        return [], []
    data = b'\n'.join(row[0] for row in rows) + b'\n'
    without_specs = ('stackptrflow', 'shadowvar', 'multicse', 'extrapopsetup', 'constbase',
                     'varnodeprops', 'forcegoto', 'switchnorm', 'segmentize', 'starttypes', 'startcleanup')
    spec = [] if action in without_specs else spec_args(arch)
    actual = invoke([BLOOD, *spec], data).splitlines()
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
                pos = next((j for j, (a, b) in enumerate(zip(after, actual[i])) if a != b),
                           min(len(after), len(actual[i])))
                start = max(pos - 45, 0)
                print(f'{action} {arch} row {i} byte {pos}\n'
                      f'expected {after[start:pos+160]!r}\nactual   {actual[i][start:pos+160]!r}', flush=True)
    return expected, actual


def planted(expected, actual):
    indices = sorted({0, len(expected) // 2, len(expected) - 1})
    if len(indices) != 3:
        raise RuntimeError('Need at least three exact comparisons for the corruption test')
    corrupt = actual.copy()
    first, middle, last = indices
    counter, sep, rest = corrupt[first].partition(b':')
    corrupt[first] = str(int(counter) + 1).encode() + sep + rest
    corrupt[middle] = corrupt[middle].replace(b' B0:', b' B99:', 1)
    corrupt[last] = corrupt[last].rsplit(b' ', 1)[0]
    control = differences(expected, actual)
    if control:
        raise RuntimeError(f'Corruption test needs a clean baseline, found {len(control)} different rows')
    detected = differences(expected, corrupt)
    if detected != indices:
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
    parser.add_argument('--action', choices=MODES, action='append')
    parser.add_argument('fixtures', nargs='*')
    args = parser.parse_args()
    start = time.monotonic()
    if not args.skip_build:
        build_judge()
    if args.build_only:
        return 0
    if not BLOOD.exists():
        parser.error('Run python3 -I harness/lane.py dcall run dcall.main build/lanes/dcall/run first')

    actions = args.action or list(MODES)
    gen_stats = {a: Counter() for a in actions}
    fixture_stats = {a: Counter() for a in actions}
    for action in actions:
        generated = generate(action, args.cases)
        expected, actual = check(action, generated, gen_stats[action], args.details, GENERATED_ARCH)
        print(f'{action} generated {dict(gen_stats[action])}', flush=True)
        if action == 'stackptrflow' and gen_stats[action]['invocations'] >= 3:
            planted(expected, actual)

    jobs = []
    if not args.no_fixtures:
        paths = ([oracle.FIXTURES / name for name in args.fixtures]
                 if args.fixtures else sorted(oracle.FIXTURES.glob('*.xml')))
        for path in paths:
            tree = ET.parse(path)
            arch = tree.find('.//binaryimage').get('arch')
            jobs.extend((path, name, arch) for name in functions(tree))

        def batch(group):
            with slot('ghidra'):
                checked = []
                for path, name, arch in group:
                    rows = fixture(path, name)
                    if 'normalizesetup' in actions and not any(row[0].startswith(b'normalizesetup ') for row in rows):
                        rows.extend(row for row in fixture(path, name, normalize=True)
                                    if row[0].startswith(b'normalizesetup '))
                    checked.append((arch, rows))
                return checked

        captures_by_arch = defaultdict(list)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for group in pool.map(batch, (jobs[i::args.jobs] for i in range(args.jobs))):
                for arch, cases in group:
                    for action in actions:
                        prefix = action.encode() + b' '
                        rows = [row for row in cases if row[0].startswith(prefix)]
                        if not rows:
                            fixture_stats[action]['no_invocation'] += 1
                        captures_by_arch[(action, arch)].extend(rows)
        for (action, arch), rows in captures_by_arch.items():
            check(action, rows, fixture_stats[action], args.details, arch)

    for action, stats in fixture_stats.items():
        print(f'{action} fixtures {len(jobs)} functions {dict(stats)}')
    print(f'{time.monotonic() - start:.2f}s')
    return int(any(gen_stats[a]['changed'] < args.min_changing or gen_stats[a]['different']
                   or fixture_stats[a]['different'] for a in actions))


if __name__ == '__main__':
    sys.exit(main())
