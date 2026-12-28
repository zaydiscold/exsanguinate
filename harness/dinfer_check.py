"""Differential checks against Ghidra ruleaction.cc, typeop.cc and coreaction.cc."""
import argparse
import concurrent.futures
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_check as rc

WORK = rc.ROOT / 'build/lanes/dinfer'
JUDGE, RUN = WORK / 'judge', WORK / 'run'
RULES = ['ActionInferTypes', 'RulePtrArith', 'RuleLoadVarnode', 'RuleStoreVarnode']


def build():
    src = Path(__file__).with_name('dinfer_judge.cc')
    objs = sorted(p for p in (rc.ROOT / 'build/oracle/obj').glob('*.o') if p.name != 'consolemain.o')
    WORK.mkdir(exist_ok=True, parents=True)
    if not JUDGE.exists() or any(p.stat().st_mtime_ns > JUDGE.stat().st_mtime_ns
                                 for p in [src, src.with_name('rule_judge.cc'), *objs]):
        subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__',
                        '-DOPACTION_DEBUG', '-I', rc.CPP, src, *objs, '-lz', '-o', JUDGE], check=True)


def ptr(size, target, word=1):
    return f'9 {size} {word} {target}'


def cases(name, count):
    for i in range(count):
        g = rc.Graph()
        miss = i % 7 == 6
        width = (2, 4, 8)[i % 3]
        size = (1, 2, 4, 8)[i // 3 % 4]
        n = 1 + (i * 127 % 30001)
        if i & 1:
            n = -n
        types = {}
        if name == 'ActionInferTypes':
            a = g.inp(width, 32 + 16 * i)
            word = 1 + i % 2
            j = i // 3 % 10
            elem = f'14 {size}'
            if j == 0:
                types[a] = f'3 {width}'
                g.op('COPY', width, a)
            elif j in (1, 2, 3):
                target = [elem, f'4 {size * 2}', f'7 4 {elem}'][j - 1]
                types[a] = ptr(width, target, word)
                inc = g.const(width, n)
                out = g.op('INT_ADD', width, a, inc)
                g.op('LOAD', size, g.const(8, 1), out)
            elif j == 4:
                types[a] = ptr(width, elem, word)
                val = g.op('LOAD', size, g.const(8, 1), a)
                g.op('STORE', 0, g.const(8, 1), g.inp(width), val)
            elif j == 5:
                types[a] = f'4 {width}'
                g.op('SUBPIECE', width // 2, a, g.const(4, width // 2))
            elif j == 6:
                types[a] = f'13 {width}'
                g.op('INT_EQUAL', 1, a, g.const(width, n))
            elif j == 7:
                types[a] = f'10 {width}'
                g.op('INT_XOR', width, a, g.const(width, 1 << (width*8-1)))
            else:
                types[a] = f'13 {width}'
                out = g.op('COPY', width, a)
                g.op('INT_SLESS' if j == 8 else 'INT_LESS', 1, out, g.inp(width))
            yield serialize(name, g, 0, types, [a] if miss else [])
            continue
        if name == 'RulePtrArith':
            p = g.inp(width, 32 + 16 * i)
            j = i // 12 % 6
            word = 1 if j < 4 else 2
            scale = max(1, size // word)
            dt = f'14 {max(word, size)}'
            if j == 0:
                x = g.const(width, n * scale)
            elif j == 1:
                x = g.op('INT_MULT', width, g.inp(width), g.const(width, n * scale))
            elif j == 2:
                x = g.op('INT_MULT', width, g.inp(width), g.const(width, scale))
                x = g.op('INT_ADD', width, x, g.const(width, n * scale))
            elif j == 3:
                dt = f'4 {size * 2}'
                x = g.const(width, (n * 2 + 1) * size)
            elif j == 4:
                dt = f'7 4 14 {max(size, 2)}'
                x = g.const(width, (n * 4 + 1) * scale)
            else:
                x = g.const(width, n * scale)
            index = g.ops
            out = g.op('INT_ADD', width, *([p, x] if i % 5 else [x, p]))
            types[p] = types[out] = ptr(width, dt, word)
            if not miss:
                g.op('COPY', width, out)
        else:
            space = g.const(8, 1)
            addr = g.inp(width, i * 16) if miss else g.const(width, n)
            index = g.ops
            if name == 'RuleLoadVarnode':
                g.op('LOAD', size, space, addr)
            else:
                g.op('STORE', 0, space, addr, g.inp(size, 16 * i + 8))
        yield serialize(name, g, index, types)


def serialize(name, g, index, types, unlocked=()):
    row = g.line(name).split()
    row[1:3] = [str(index), '0']
    return ' '.join(row + ['M'] + [f'{v} {int(v not in unlocked)} {dt}' for v, dt in types.items()])


def check(name, count):
    lines = list(cases(name, count))
    if len(set(lines)) != count:
        raise ValueError(f'{name} duplicate cases')
    with rc.slot('ghidra'):
        expected = rc.execute([JUDGE, rc.HOME], lines)
    actual = rc.execute([RUN], ['T ' + row for row in lines])
    assert len(expected) == len(lines)
    diffs = rc.compare(expected, actual)
    for i, a, b in diffs[:2]:
        print(f'{name} {i} {lines[i-1]}\nexpected {a}\n  actual {b}', file=sys.stderr)
    if name == 'ActionInferTypes':
        print(f'{name} {count*8} pass snapshots, {len(diffs)} differing functions')
        return None if not diffs else rc.Score(name, count, 0, 0, len(diffs))
    counts = [int(s.split()[0].split(':')[1]) for s in expected]
    if len(expected) >= 5:
        planted = expected.copy()
        for j in (0, 2, 4):
            planted[j] = planted[j].replace(':', '!', 1)
        assert [i for i, _, _ in rc.compare(expected, planted)] == [1, 3, 5]
    return rc.Score(name, count, sum(v > 0 for v in counts), sum(counts), len(diffs))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('names', nargs='*')
    ap.add_argument('--cases', type=int, default=2600)
    ap.add_argument('--min-firing', type=int, default=2000)
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--judge-only', action='store_true')
    args = ap.parse_args()
    build()
    if args.judge_only:
        return
    if args.build:
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dinfer', 'run', 'dinfer.main', RUN], check=True)
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda name: check(name, args.cases), args.names or RULES))
    results = [r for r in results if r is not None]
    for score in results:
        print(score)
    print(f'{time.monotonic() - start:.2f}s')
    if any(s.firing < args.min_firing or s.differences or s.firing == s.cases for s in results):
        sys.exit(1)


if __name__ == '__main__':
    main()
