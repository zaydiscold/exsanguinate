"""Replay action inputs from action.cc and compare the resulting function states."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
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
from dcore_check import functions, specs
from slot import slot

CPP = oracle.FIXTURES.parent / 'cpp'
WORK = oracle.ROOT / 'build/lanes/dcore'
JUDGE = WORK / 'judge'
RUN = WORK / 'dump'
DRIVER = oracle.ROOT / 'harness/dcore_judge.cc'
ARCH = 'x86:LE:32:default:gcc'


def space_check():
    if shutil.disk_usage('/').free < 12 * 1024**3:
        raise SystemExit('Under 12 GiB free')


def build():
    space_check()
    objects = sorted(p for p in (oracle.ROOT / 'build/oracle/obj').glob('*.o')
                     if p.name not in ('action.o', 'consolemain.o', 'heritage.o', 'flow.o'))
    if not objects:
        raise SystemExit('Missing oracle objects')
    paths = [Path(__file__), CPP / 'action.cc', CPP / 'consolemain.cc', CPP / 'heritage.cc', CPP / 'flow.cc', DRIVER.with_name('dcore_inject.hh'), DRIVER, *objects]
    if JUDGE.exists() and all(p.stat().st_mtime_ns < JUDGE.stat().st_mtime_ns for p in paths):
        return
    WORK.mkdir(parents=True, exist_ok=True)
    with slot('ghidra'), tempfile.TemporaryDirectory(dir=WORK) as tmp:
        src = Path(tmp) / 'action.cc'
        marker = '      res = apply(data);'
        original = (CPP / 'action.cc').read_text()
        if original.count(marker) != 1:
            raise RuntimeError('Action::perform changed')
        src.write_text(original.replace('namespace ghidra {', '''namespace ghidra {
void dcore_before(const string &, const Funcdata &);
void dcore_after(const string &, const Funcdata &);''', 1).replace(marker, '''      dcore_before(getName(), data);
      res = apply(data);
      dcore_after(getName(), data);'''))
        heritage = Path(tmp) / 'heritage.cc'
        text = (CPP / 'heritage.cc').read_text()
        for marker, change in [
            ('namespace ghidra {', '''namespace ghidra {
template <class Base> struct ObservedWidener : Base {
  int updates = 0, second = 0;
  bool doWidening(const ValueSet &v, CircleRange &r, const CircleRange &next) override {
    ++updates;
    if (v.getCount() == 2) ++second;
    return Base::doWidening(v,r,next);
  }
};
void dcore_values(const Funcdata &, ValueSetSolver &, const vector<PcodeOp *> &, bool, int, int);
void dcore_split(PreferSplitManager &, bool);'''),
            ('WidenerNone widener;', 'ObservedWidener<WidenerNone> widener;'),
            ('WidenerFull fullWidener;', 'ObservedWidener<WidenerFull> fullWidener;'),
            ('vsSolver.solve(10000,widener);', 'vsSolver.solve(10000,widener); '
             'dcore_values(*fd,vsSolver,reads,false,widener.updates,widener.second);'),
            ('vsSolver.solve(10000, fullWidener);', 'vsSolver.solve(10000, fullWidener); '
             'dcore_values(*fd,vsSolver,reads,true,fullWidener.updates,fullWidener.second);'),
            ('splitmanage.split();', 'dcore_split(splitmanage,false);'),
            ('splitmanage.splitAdditional();', 'dcore_split(splitmanage,true);'),
        ]:
            if text.count(marker) != 1:
                raise RuntimeError(f'Heritage observer point moved: {marker}')
            text = text.replace(marker, change)
        heritage.write_text(text)
        flow = Path(tmp) / 'flow.cc'
        text = (CPP / 'flow.cc').read_text()
        for marker, change in [
            ('namespace ghidra {', """namespace ghidra {
void dcore_inject_before(FlowInfo &, InjectPayload &, InjectContext &, PcodeOp *);
void dcore_inject_after(FlowInfo &);"""),
            ('payload->inject(icontext,emitter);',
             'dcore_inject_before(*this,*payload,icontext,op); payload->inject(icontext,emitter);'),
            ('injectUserOp(op);', 'injectUserOp(op); dcore_inject_after(*this);'),
            ('    deleteCallSpec(fc);', '    deleteCallSpec(fc); dcore_inject_after(*this);'),
        ]:
            if text.count(marker) != 1:
                raise RuntimeError(f'Flow observer point moved: {marker}')
            text = text.replace(marker, change)
        flow.write_text(text)
        dest = Path(tmp) / 'judge'
        subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-fno-access-control', '-D__TERMINAL__',
                        '-DOPACTION_DEBUG', '-I', CPP, src, heritage, flow, DRIVER, *objects, '-lz', '-o', dest], check=True)
        dest.replace(JUDGE)


def invoke(argv, data):
    space_check()
    with tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out:
        inp.write(data)
        inp.seek(0)
        subprocess.run(argv, stdin=inp, stdout=out, check=True, timeout=50,
                       env=dict(os.environ, SLEIGHHOME=oracle.HOME))
        out.seek(0)
        return out.read()


def capture(raw, label):
    for line in raw.splitlines():
        if line.startswith(b'DCORE '):
            record, changed, expected = line[6:].split(b'\t')
            yield (label, record, int(changed), expected)


def fixtures(jobs):
    with slot('ghidra'):
        result = []
        for path, name, arch in jobs:
            command = '\n'.join([f'load test file {path}', *oracle.setup(path, name), 'decompile', 'quit', ''])
            raw = invoke([JUDGE], command.encode())
            label = f'{path.name} {name}'
            rows = list(capture(raw, label))
            if b'Decompilation complete' not in raw or not rows:
                raise RuntimeError(f'{label} {raw[-400:]!r}')
            result.append((arch, rows))
        return result


SUITES = {
    'later': (range(4), ('heritage', 'deadcode')),
    'revisit': (range(4, 8), ('heritage', 'deadcode')),
    'guards': (range(10, 20), ('partial', 'full', 'heritage')),
    'inject': (range(40, 50), ('inject',)),
    'splits': (range(20, 34), ('split', 'additional')),
    'splits-be': (range(20, 34), ('split', 'additional')),
}


def generated(arch, count, suite):
    modes, keys = SUITES[suite]
    data = ''.join(f'{modes[i % len(modes)]} {i * 33461 + 421}\n' for i in range(count))
    with slot('ghidra'):
        raw = invoke([JUDGE, 'generated', oracle.HOME, arch], data.encode())
    rows = list(capture(raw, 'generated'))
    calls = Counter(row[1].split(b' ', 1)[0].decode() for row in rows)
    if any(calls[key] != count for key in keys if key != 'full'):
        raise RuntimeError('Generated actions missing')
    return rows


def differences(want, got):
    if len(want) != len(got):
        raise RuntimeError(f'{len(want)} expected, {len(got)} returned')
    return [i for i, (a, b) in enumerate(zip(want, got)) if a != b]


def plant(rows):
    want = rows[:]
    got = rows[:]
    if len(rows) < 3:
        raise RuntimeError('Three exact controls required')
    ix = [0, len(rows) // 2, len(rows) - 1]
    # Keep arity and field positions intact for the two numeric corruptions.
    for index, marker, offset in zip(ix, *{
            b'I': ((b'I', b'O'), (2, 4)),
            b'V': ((b'N', b'R'), (2, 4)),
            b'H': ((b'B', b'O'), (1, 5)),
    }[got[0][:1]]):
        words = got[index].split()
        pos = words.index(marker) + offset
        words[pos] = str(int(words[pos]) ^ 1).encode()
        got[index] = b' '.join(words)
    got[ix[2]] = got[ix[2]].rsplit(b' ', 1)[0]
    if differences(want, got) != ix:
        raise RuntimeError('Missed planted differences')
    return len(ix)


def check(arch, rows, counts, args):
    if not rows:
        return
    sla = specs(arch)[0]
    for start in range(0, len(rows), 128):
        batch = rows[start:start + 128]
        records = b''.join(row[1] + b'\n' for row in batch)
        actual = invoke([RUN, 'replay', sla], records).splitlines()
        expected = [r[3] for r in batch]
        wrong = set(differences(expected, actual))
        for i, (label, record, changed, ref) in enumerate(batch):
            key = record.split(b' ', 1)[0].decode()
            tally = counts[key]
            tally['calls'] += 1
            if key == 'inject':
                fields = record.split()
                site, nc = int(fields[4]), int(fields[7])
                direct = any(int(fields[j]) == site for j in range(8, 8 + nc * 3, 3))
                tally['call' if direct else 'userop'] += 1
                tally['shifted'] += any(int(x.split()[2]) != 0 for x in ref.split(b' C ')[1:])
            if key in ('partial', 'full'):
                _, iterations, updates, second, _ = ref.split(b' ', 4)
                tally['cyclic_updates'] += int(updates) > 0
                if key == 'full':
                    tally['widening_attempts'] += int(second) > 0
                tally['nodes'] += ref.count(b' N ')
                for item in ref.split(b' R ')[1:]:
                    fields = item.split()
                    tally['loads' if fields[1] == b'2' else 'stores'] += 1
                    if len(fields) == 10 and fields[6] != fields[7]:
                        tally['bounded_reads'] += 1
            if key in ('heritage', 'deadcode'):
                tally['max_pass_before'] = max(tally['max_pass_before'], int(record.split(b' ', 8)[7]))
                tally['restart'] += int(ref.split(b' ', 3)[2])
            tally['changed'] += changed
            if i in wrong:
                tally['different'] += 1
                if tally['different'] <= args.details:
                    got = actual[i]
                    pos = next((k for k, (a, b) in enumerate(zip(ref, got)) if a != b), min(len(ref), len(got)))
                    left = max(0, pos - 62)
                    print(f'{key} {label} row {start+i} byte {pos}\n'
                          f'want {ref[left:pos+160]!r}\ngot  {got[left:pos+160]!r}', flush=True)
            else:
                tally['exact'] += 1
        for key, tally in counts.items():
            if not tally['planted']:
                controls = [actual[i] for i, r in enumerate(batch)
                            if i not in wrong and r[2] and r[1].startswith(key.encode() + b' ')]
                if controls:
                    tally['planted'] = plant(controls if len(controls) >= 3 else controls * 3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--no-fixtures', action='store_true')
    parser.add_argument('--suite', choices=SUITES, default='later')
    parser.add_argument('--cases', type=int)
    parser.add_argument('--jobs', type=int, choices=(1, 2), default=2)
    parser.add_argument('--details', type=int, default=4)
    parser.add_argument('fixtures', nargs='*')
    args = parser.parse_args()
    start = time.monotonic()
    build()
    if args.build_only:
        return 0
    failed = False
    if args.cases is None:
        args.cases = {'later': 2400, 'revisit': 2400, 'guards': 10200, 'splits': 7280, 'splits-be': 7280, 'inject': 7000}[args.suite]
    if args.cases:
        counts = {key: Counter() for key in SUITES[args.suite][1]}
        arch = 'PowerPC:BE:32:default:default' if args.suite == 'splits-be' else ARCH
        check(arch, generated(arch, args.cases, args.suite), counts, args)
        for key, c in counts.items():
            print(key, 'generated', dict(c), flush=True)
            failed |= c['different'] > 0 or not c['calls'] or (args.cases >= 2000 and
                (c['changed'] < 2000 or not c['planted']))
            if args.suite == 'revisit' and args.cases >= 2000:
                failed |= c['restart'] < 2000
            if key == 'full' and args.cases >= 10000:
                failed |= c['widening_attempts'] < 2000
            if key == 'inject' and args.cases >= 4000:
                failed |= c['call'] < 2000 or c['userop'] < 2000 or not c['shifted']
            if key == 'inject' and args.cases >= 7000:
                failed |= c['shifted'] < 2000
            if key in ('partial', 'full') and args.cases >= 5000:
                failed |= c['loads'] < 2000 or c['stores'] < 2000
    if not args.no_fixtures:
        jobs = []
        for path in ([oracle.FIXTURES / p for p in args.fixtures] or sorted(oracle.FIXTURES.glob('*.xml'))):
            tree = ET.parse(path)
            arch = tree.find('.//binaryimage').get('arch')
            jobs.extend((path, name, arch) for name in functions(tree))
        counts = {a: Counter() for a in ('heritage', 'deadcode', 'partial', 'full', 'split', 'additional', 'inject')}
        by_arch = defaultdict(list)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for group in pool.map(fixtures, (jobs[i::args.jobs] for i in range(args.jobs))):
                for arch, rows in group:
                    by_arch[arch].extend(rows)
                    for key, c in counts.items():
                        if not any(r[1].startswith(key.encode() + b' ') for r in rows):
                            c['no_call'] += 1
        for arch, rows in by_arch.items():
            check(arch, rows, counts, args)
        for key, c in counts.items():
            print(key, 'fixtures', len(jobs), 'functions', dict(c), flush=True)
            failed |= c['different'] > 0 or (key in ('heritage', 'deadcode') and c['no_call'] > 0)
            if not args.fixtures:
                failed |= not c['calls'] or (c['changed'] and not c['planted'])
    print(f'{time.monotonic()-start:.2f}s')
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
