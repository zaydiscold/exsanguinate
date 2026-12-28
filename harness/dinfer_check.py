"""Differential checks against Ghidra ruleaction.cc, typeop.cc and coreaction.cc."""
import argparse
from collections import Counter
import concurrent.futures
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_check as rc
import oracle
import passes

WORK = rc.ROOT / 'build/lanes/dinfer'
JUDGE, RUN = WORK / 'judge', WORK / 'run'
RULES = """ActionInferTypes TypeOp ActionSetCasts RulePtrFlow RuleFuncPtrEncoding RulePtraddUndo RulePtrsubUndo RuleSegment
RulePiecePathology RulePushPtr RuleStructOffset0 RulePtrArith RuleIndirectConcat RuleLoadVarnode RuleStoreVarnode
RuleMultNegOne RuleAddUnsigned Rule2Comp2Sub RuleSubRight RuleFloatSignCleanup RuleExpandLoad
RulePtrsubCharConstant RuleExtensionPush RulePieceStructure""".split()


def build():
    src = Path(__file__).with_name('dinfer_judge.cc')
    objs = sorted(p for p in (rc.ROOT / 'build/oracle/obj').glob('*.o') if p.name != 'consolemain.o')
    WORK.mkdir(exist_ok=True, parents=True)
    upstream = rc.CPP / 'ruleaction.cc'
    if not JUDGE.exists() or any(p.stat().st_mtime_ns > JUDGE.stat().st_mtime_ns
                                 for p in [src, src.with_name('rule_judge.cc'), upstream, Path(__file__), *objs]):
        body = upstream.read_text().split('// int4 RuleIndirectConcat::applyOp',1)[1].split('\n// }\n',1)[0]
        body = '\n'.join(line.removeprefix('// ') for line in body.splitlines())
        body = body.replace('data.splitVarnode(', 'splitStorage(data,')
        unit = f'#include "{src}"\nnamespace {{ int4 inactiveConcat{body}\n}}\n}}\n'
        subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__',
                        '-DOPACTION_DEBUG', '-I', rc.CPP, '-x', 'c++', '-', '-x', 'none', *objs, '-lz', '-o', JUDGE],
                       input=unit, text=True, check=True)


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
        string_address = 4096 + (i % 256) * 16
        if name == 'ActionInferTypes':
            a = g.inp(width, 32 + 16 * i)
            word = 1 + i % 2
            j = i // 3 % 16
            elem = f'14 {size}'
            if j == 0:
                types[a] = f'3 {width}'
                g.op('COPY', width, a)
            elif j in (1, 2, 3):
                target = [elem, f'4 {size * 2}', f'7 4 {elem}'][j - 1]
                types[a] = ptr(width, target, word)
                inc = g.const(width, n)
                out = g.op('INT_ADD', width, a, inc)
                g.op('LOAD', size, g.const(8, 3), out)
            elif j == 4:
                types[a] = ptr(width, elem, word)
                val = g.op('LOAD', size, g.const(8, 3), a)
                g.op('STORE', 0, g.const(8, 3), g.inp(width), val)
            elif j == 5:
                types[a] = f'4 {width}'
                g.op('SUBPIECE', width // 2, a, g.const(4, width // 2))
            elif j == 6:
                types[a] = f'13 {width}'
                g.op('INT_EQUAL', 1, a, g.const(width, n))
            elif j in (10,11,12,13):
                types[a] = f'3 {width}'
                if j == 10:
                    g.op('SUBPIECE', width // 2, a, g.const(4,0))
                elif j == 11:
                    g.op('INT_SLESS', 1, a, x2 := g.inp(width, 16*i+64))
                    g.op('COPY', width, x2)
                elif j == 12:
                    g.op('INT_LESS', 1, a, g.const(width, n))
                else:
                    types[a] = ptr(width, f'3 {size}', word)
                    val = g.op('LOAD', size, g.const(8, 3), a)
                    g.op('INT_LESS', 1, val, g.const(size, n))
            elif j in (14,15):
                types[a] = f'{13 if j == 14 else 14} {width}'
                g.op('RETURN', 0, g.const(8, 0), a)
                g.op('RETURN', 0, g.const(8, 0), g.inp(width, 16*i+64))
            elif j == 7:
                types[a] = f'10 {width}'
                g.op('INT_XOR', width, a, g.const(width, 1 << (width*8-1)))
            else:
                types[a] = f'13 {width}'
                out = g.op('COPY', width, a)
                g.op('INT_SLESS' if j == 8 else 'INT_LESS', 1, out, g.inp(width))
            yield serialize(name, g, 0, types, [a] if miss else [])
            continue
        index = 0
        x = lambda w: g.inp(w, 256 + i*64 + g.count*16)
        if name in ('ActionSetCasts', 'TypeOp'):
            opcodes = [*range(1, 45), *range(46, 74)]
            opc = opcodes[i % len(opcodes)]
            k = i // len(opcodes)
            width = (1, 2, 4, 8)[k % 4]
            if 41 <= opc <= 59:
                width = (4, 8)[k % 2]
            if opc in (17,18):
                width = (1,2,4)[k % 3]
            if opc == 63:
                width = (2,4,8)[k % 3]
            a = x(width)
            types[a] = f'{(13, 14, 10, 13, 14)[k % 5]} {width}'
            args = [a]
            outsize = width
            if opc in (2,3):
                args = [g.const(8, 3), a]
                if i % 2:
                    types[a] = ptr(width, f'14 {size}')
                if opc == 3:
                    args.append(x(size))
                    types[args[2]] = f'13 {size}'
                    outsize = 0
                else:
                    outsize = size
            elif opc in (4,5,6,7,8,10):
                if opc == 5:
                    args.append(x(1))
                outsize = 0
            elif opc == 9:
                args = [g.const(4, 0), a]
            elif opc == 61:
                index = 1
                g.op('COPY',width,x(width))
                args.append(g.iop(0))
            elif opc == 67:
                args = [g.const(8, 3), x(2), a]
            elif opc == 68:
                args.append(g.const(4, k))
            elif opc in (64,69):
                pass
            elif opc in (17,18):
                outsize = min(8, 2 * width)
            elif opc in (24,25,37,46,*range(51,60),72,73,1):
                if opc in (37,46):
                    outsize = 1
            elif opc == 63:
                args.append(g.const(4, 0))
                outsize = max(1, width // 2)
            elif opc in (65,66):
                types[a] = ptr(width, '4 8' if opc == 66 else '14 4')
                args.append(g.const(width, 4))
                if opc == 65:
                    args.append(g.const(width, 4))
            else:
                b = x(width) if k % 2 else g.const(width, n)
                args.append(b)
                types[b] = f'{13 if k % 3 else 14} {width}'
                if opc in (*range(11,17),21,22,23,*range(38,45)):
                    outsize = 1
                if opc == 62:
                    outsize = 2 * width
                if opc in (70,71):
                    args.append(g.const(4, 1))
                    if opc == 70:
                        args.append(g.const(4, 3))
            val = g.op(opc, outsize, *args)
            if val is not None and outsize <= 8:
                types[val] = f'{(14, 13, 10)[k % 3]} {outsize}'
            yield serialize(name, g, index, types, [] if k % 2 else types)
            continue
        if name == 'RulePtrFlow':
            v = x(width)
            if miss:
                g.op('COPY', width, v)
            elif i % 2:
                g.op('LOAD', size, g.const(8, 3), v)
            else:
                g.op('BRANCHIND', 0, v)
        elif name == 'RuleFuncPtrEncoding':
            val = g.op('INT_AND', width, x(width), g.const(width, -2 if miss else -4))
            index = 1
            g.op('CALLIND', 0, val)
        elif name == 'RulePtraddUndo':
            p = x(width)
            types[p] = ptr(width, f'14 {size}')
            arg = x(width) if i % 2 else g.const(width, n)
            g.op('PTRADD', width, p, arg, g.const(width, size if miss else size + 1))
        elif name == 'RulePtrsubUndo':
            p = x(width)
            types[p] = ptr(width, f'4 {2*size}')
            val = g.op('PTRSUB', width, p, g.const(width, size if miss else 2*size+1))
            if not miss:
                g.op('INT_ADD', width, val, g.const(width, n))
        elif name == 'RuleSegment':
            seg = g.const(2, n)
            off = x(2) if miss else g.const(2, i)
            g.op('SEGMENTOP', 4, g.const(8, 3), seg, off)
        elif name == 'RulePiecePathology':
            high = g.op('SUBPIECE', width//2, x(width), g.const(4, 0 if miss else width//2))
            index = 1
            value = g.op('PIECE', width, high, x(width//2))
            g.op('RETURN', 0, g.const(8, 0), value)
        elif name == 'RulePushPtr':
            p = x(width)
            types[p] = ptr(width, f'14 {size}')
            val = g.op('INT_ADD', width, p, g.const(width, n))
            if miss:
                g.op('COPY', width, val)
            else:
                for _ in range(1 + i % 3):
                    g.op('INT_ADD', width, val, x(width))
        elif name == 'RuleStructOffset0':
            p = x(width)
            types[p] = ptr(width, f'14 {size}' if miss else (f'4 {2*size}' if i % 2 else f'7 3 14 {size}'))
            if i % 4 < 2:
                g.op('LOAD', size, g.const(8, 3), p)
            else:
                g.op('STORE', 0, g.const(8, 3), p, x(size))
        elif name == 'RuleMultNegOne':
            g.op('INT_MULT', width, x(width), g.const(width, -2 if miss else -1))
        elif name == 'RuleAddUnsigned':
            c = g.const(width, 1 if miss else -1 - abs(n) % (1 << (width * 6)))
            types[c] = f'13 {width}'
            g.op('INT_ADD', width, x(width), c)
        elif name == 'Rule2Comp2Sub':
            value = g.op('INT_2COMP', width, x(width))
            other = g.const(width, n)
            g.op('INT_SUB' if miss else 'INT_ADD', width, *([value, other] if i % 2 else [other, value]))
        elif name == 'RuleSubRight':
            val = g.op('SUBPIECE', width//2, x(width), g.const(4, 0 if miss else width//2))
            if i % 3:
                g.op('INT_RIGHT' if i % 2 else 'INT_SRIGHT', width//2, val, g.const(4, i % (4*width)))
        elif name == 'RuleFloatSignCleanup':
            width = 4 if i % 4 < 2 else 8
            sign = 1 << (width*8 - 1)
            mask = sign if i % 2 else sign-1
            val = g.op('INT_XOR' if i % 2 else 'INT_AND', width, x(width), g.const(width, mask ^ int(miss)))
            types[val] = f'10 {width}'
        elif name == 'RuleExpandLoad':
            p = x(width)
            types[p] = ptr(width, f'13 {width}')
            if i % 2:
                p = g.op('INT_ADD', width, p, g.const(width, width//2))
                index = 1
            sz = width if miss else width//2
            val = g.op('LOAD', sz, g.const(8, 3), p)
            if i % 2:
                a = g.op('INT_AND', sz, val, g.const(sz, n))
                g.op('INT_EQUAL', 1, a, g.const(sz, i))
            else:
                g.op('COPY', sz, val)
        elif name == 'RulePtrsubCharConstant':
            p = g.const(8, 0)
            types[p] = ptr(8, '16 0')
            val = g.op('PTRSUB', 8, p, g.const(8, 8192 if miss else string_address), pc=i)
            types[val] = ptr(8, '20 1')
            if i % 2:
                g.op('PTRADD', 8, val, g.const(8, i % 5), g.const(8, 1 + i % 3))
            else:
                g.op('COPY', 8, val)
        elif name == 'RuleExtensionPush':
            val = g.op('INT_ZEXT' if i % 2 else 'INT_SEXT', width, x(width//2))
            for _ in range(1 if miss else 2 + i % 3):
                g.op('PTRADD', width, x(width), val, g.const(width, size))
        elif name == 'RulePieceStructure':
            if i % 2:
                val = g.op('INT_ZEXT', width, x(width//2))
            else:
                val = g.op('PIECE', width, x(width//2), x(width//2))
            types[val] = f'{14 if miss else 4} {width}'
        elif name == 'RuleIndirectConcat':
            high = x(width)
            low = x(size)
            v = g.op('PIECE', width + size, high, low)
            g.op('COPY', width, x(width))
            index = 2
            out = g.op('INDIRECT', width + size, v, g.const(8, i) if miss else g.iop(1))
            if i % 2:
                g.op('COPY', width + size, out)
        elif name == 'RulePtrArith':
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
            space = g.const(8, 3)
            addr = g.inp(width, i * 16) if miss else g.const(width, n)
            index = g.ops
            if name == 'RuleLoadVarnode':
                g.op('LOAD', size, space, addr)
            else:
                g.op('STORE', 0, space, addr, g.inp(size, 16 * i + 8))
        yield serialize(name, g, index, types, string_address=string_address)


def serialize(name, g, index, types, unlocked=(), string_address=4096):
    row = g.line(name).split()
    row[1:3] = [str(index), '0']
    return ' '.join(row + ['M', str(string_address)] + [f'{v} {int(v not in unlocked)} {dt}' for v, dt in types.items()])


def check(name, count):
    lines = list(cases(name, count))
    if len(set(lines)) != count:
        raise ValueError(f'{name} duplicate cases')
    with rc.slot('ghidra'):
        expected = rc.execute([JUDGE, rc.HOME] + (['real'] if name == 'RuleSegment' else []), lines)
    actual = rc.execute([RUN], ['T ' + row for row in lines])
    assert len(expected) == len(lines)
    diffs = rc.compare(expected, actual)
    for i, a, b in diffs[:2]:
        print(f'{name} {i} {lines[i-1]}\nexpected {a}\n  actual {b}', file=sys.stderr)
    if name in ('ActionInferTypes', 'ActionSetCasts', 'TypeOp'):
        print(f'{name} {count * (8 if name == "ActionInferTypes" else 1)} snapshots, {len(diffs)} differing functions')
        return None if not diffs else rc.Score(name, count, 0, 0, len(diffs))
    counts = [int(s.split()[0].split(':')[1]) for s in expected]
    if name == 'RulePtrArith' and count >= 5 and not diffs:
        planted = actual.copy()
        planted[0] = planted[0].replace('A0:1', 'A0:0', 1)
        planted[2] = planted[2].replace(':65 ', ':19 ', 1)
        planted[4] = planted[4].replace('/9.', '/7.', 1)
        caught = [i for i, _, _ in rc.compare(expected, planted)]
        if caught != [1, 3, 5]:
            raise AssertionError(f'corruptions reported on {caught}')
        print('Corruption audit caught only case 1 (count), 3 (opcode), 5 (type)')
    return rc.Score(name, count, sum(v > 0 for v in counts), sum(counts), len(diffs))


def capture(item):
    file, name = item
    path = oracle.FIXTURES / file
    try:
        rows = rc.execute([JUDGE, rc.HOME, '--fixture', path], rc.fixture_commands(path, name))
        return [f'{file}/{name}\t{row}' for row in rows] or [f'{file}/{name}\t!no-pass']
    except RuntimeError as exc:
        print(item, exc, file=sys.stderr)
        return [f'{file}/{name}\t!oracle']


def fixtures(reuse=False):
    cache = WORK / 'passes.tsv'
    if not reuse:
        items = list(passes.functions())
        def group(batch):
            with rc.slot('ghidra'):
                return [row for item in batch for row in capture(item)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            groups = pool.map(group, [items[i:i+10] for i in range(0, len(items), 10)])
            cache.write_text(''.join(row+'\n' for batch in groups for row in batch))
    rows = [line.split('\t') for line in cache.read_text().splitlines()]
    failed, names = set(), set()
    errors = Counter()
    total = 0
    mismatch = 0
    snapshots = 0
    valid = [row[1] for row in rows if len(row) == 3]
    output = rc.execute([RUN], valid)
    if len(output) != len(valid):
        raise RuntimeError('missing pass results')
    results = iter(output)
    for row in rows:
        name = row[0]
        names.add(name)
        if len(row) != 3:
            errors[row[1]] += 1
            failed.add(name)
            continue
        _, inputs, expected = row
        actual = next(results)
        snapshots += 1
        total += expected.count(',')
        if actual == expected:
            continue
        mismatch += 1
        failed.add(name)
        if actual.startswith('!'):
            errors[actual] += 1
        else:
            diff = rc.compare(expected.split(','), actual.split(','))
            errors['different type'] += len(diff)
            if mismatch <= 12:
                print(name, diff[:4], file=sys.stderr)
    print(f'Fixtures {len(names)-len(failed)}/{len(names)} functions, {snapshots-mismatch}/{snapshots} pass snapshots, {total} varnode types')
    if failed:
        print(dict(errors), sorted(failed)[:20])
    return not failed and len(names) == 158


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('names', nargs='*')
    ap.add_argument('--cases', type=int, default=2600)
    ap.add_argument('--min-firing', type=int, default=2000)
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--fixtures', action='store_true')
    ap.add_argument('--reuse', action='store_true', help='reuse the latest local fixture capture')
    ap.add_argument('--fixtures-only', action='store_true')
    ap.add_argument('--judge-only', action='store_true')
    args = ap.parse_args()
    build()
    if args.judge_only:
        return
    if args.build:
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dinfer', 'run', 'dinfer.main', RUN], check=True)
    start = time.monotonic()
    if args.fixtures or args.fixtures_only:
        ok = fixtures(args.reuse)
        if args.fixtures_only:
            sys.exit(int(not ok))
    else:
        ok = True
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda name: check(name, args.cases), args.names or RULES))
    results = [r for r in results if r is not None]
    for score in results:
        print(score, "(inactive source with splitStorage)" if score.name == "RuleIndirectConcat" else "")
    print(f'{time.monotonic() - start:.2f}s')
    if not ok or any(s.firing < args.min_firing or s.differences or s.firing == s.cases for s in results):
        sys.exit(1)


if __name__ == '__main__':
    main()
