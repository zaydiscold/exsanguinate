"""Compare single-rule ActionPool traces with action.cc and ruleaction.cc.

python3 -I harness/rule_check.py [--build] [--cases 3200] [RuleTermOrder ...]
See source/pkg/drules/API.md for the graph format and external lane API.
"""
import argparse
import concurrent.futures
from dataclasses import dataclass
from itertools import zip_longest
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import time
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
from slot import slot

ROOT = Path(__file__).resolve().parents[1]
CPP = Path('/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/cpp')
HOME = ROOT / 'build/oracle/home'
WORK = ROOT / 'build/lanes/drules'
JUDGE = WORK / 'judge'
BLOOD = WORK / 'run'
SIZES = (1, 2, 4, 8, 16)
OP = {k: int(v) for k, v in re.findall(r'CPUI_(\w+): u8 = (\d+)', (ROOT / 'source/pkg/dcore/flags.blood').read_text())}


def build_judge():
    src = ROOT / 'harness/rule_judge.cc'
    objects = sorted(p for p in (ROOT / 'build/oracle/obj').glob('*.o') if p.name != 'consolemain.o')
    if not objects or not HOME.exists():
        raise RuntimeError('build/oracle missing, run harness/oracle_build.sh first')
    if JUDGE.exists() and all(p.stat().st_mtime_ns < JUDGE.stat().st_mtime_ns for p in [src, *objects]):
        return
    WORK.mkdir(exist_ok=True, parents=True)
    tmp = WORK / f'judge.{os.getpid()}'
    try:
        subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__',
                        '-DOPACTION_DEBUG', '-I', CPP, src, *objects, '-lz', '-o', tmp], check=True)
        tmp.replace(JUDGE)
    finally:
        tmp.unlink(missing_ok=True)


def mask(size):
    return (1 << min(64, 8 * size)) - 1


def edge(rng, size, i):
    m = mask(size)
    return (0, 1, m, m - 1, m >> 1, (m >> 1) + 1, 2, 8 * size - 1,
            8 * size, 8 * size + 1, 0x55 & m, rng.getrandbits(64) & m)[i % 12]


class Graph:
    def __init__(self, blocks=1, edges=(), mode=0, breaks=0):
        self.blocks, self.edges = blocks, list(edges)
        self.mode, self.breaks = mode, breaks
        self.parts = []
        self.count = self.ops = 0
        self.last = None

    def _add(self, *fields):
        self.parts.append(' '.join(map(str, fields)))
        self.count += 1
        return self.count - 1

    def inp(self, size, offset=None, free=False):
        return self._add('F' if free else 'I', size, self.count * 32 if offset is None else offset)

    def const(self, size, value):
        return self._add('C', size, value & mask(size))

    def table(self, op_index, addresses):
        self.parts.append(' '.join(map(str, ['T', op_index, len(addresses), *addresses])))

    def iop(self, op_index):
        return self._add('J', op_index)

    def op(self, code, size, *args, b=0, pc=None, hold=False, flip=False, transformed=False):
        code = OP[code] if isinstance(code, str) else code
        pc = b * 256 + self.ops if pc is None else pc
        self.ops += 1
        v = self._add('O', b, pc, code, size, int(hold) | (2 if flip else 0) | (4 if transformed else 0), len(args), *args)
        self.last = (size, v, b) if size else None
        if size:
            return v
        self.count -= 1

    def line(self, name):
        header = [name, self.mode, self.breaks, self.blocks, len(self.edges)]
        return ' '.join([*map(str, header), *(str(i) for e in self.edges for i in e), *self.parts])


@dataclass
class Score:
    name: str
    cases: int
    firing: int
    applications: int
    differences: int

    def __str__(self):
        return (f'{self.name} {self.firing}/{self.cases} firing cases, '
                f'{self.applications} applications, {self.differences} differences')


def compare(expected, actual):
    return [(i, a, b) for i, (a, b) in enumerate(zip_longest(expected, actual), 1) if a != b]


def execute(cmd, lines):
    with tempfile.TemporaryFile(mode='w+') as stream, tempfile.TemporaryFile(mode='w+') as output:
        stream.write('\n'.join(lines) + '\n')
        stream.seek(0)
        p = subprocess.run(cmd, stdin=stream, stdout=output, stderr=subprocess.PIPE, text=True, timeout=60)
        output.seek(0)
        rows = output.read().splitlines()
    if p.returncode:
        raise RuntimeError(f'{cmd[0]} exited {p.returncode}: {p.stderr[:1000]}')
    return rows


def check(name, graphs, binary=BLOOD):
    lines = [g.line(name) if isinstance(g, Graph) else g for g in graphs]
    if not lines:
        raise ValueError('no cases')
    with slot('ghidra'):
        raw = execute([JUDGE, HOME], lines)
    if len(raw) != len(lines):
        raise RuntimeError(f'{name}: judge emitted {len(raw)} rows for {len(lines)} cases')
    expected = []
    for i, result in enumerate(raw):
        if result.startswith('M '):
            masks, result = result.split('|', 1)
            lines[i] += ' ' + masks
        expected.append(result)
    actual = execute([binary], lines)
    diffs = compare(expected, actual)
    for i, a, b in diffs[:2]:
        case = lines[i - 1] if i <= len(lines) else '<extra output>'
        print(f'case {i}: {case}\nexpected {a}\n     got {b}', file=sys.stderr)
    counts = [sum(item.startswith('A') for item in result.split('|')) for result in expected]
    return Score(name, len(lines), sum(n > 0 for n in counts), sum(counts), len(diffs))


def self_check():
    graph = Graph()
    graph.op('INT_ADD', 4, graph.const(4, 0), graph.inp(4))
    row = execute([JUDGE, HOME], [graph.line('RuleTermOrder')])[0]
    assert row.startswith('A0:1 ') and '|Z1:2:1:1:1 ' in row
    bad = [row, row.replace('i4:', 'f4:', 1), row.replace(':19 ', ':20 ', 1),
           row, row.split('|')[1], row.replace('|Z1:', '|Z0:'), row]
    assert [i for i, _, _ in compare([row] * 8, bad)] == [2, 3, 5, 6, 8]
    assert compare([row], [row, row]) == [(2, None, row)]


RULES = ('RuleEarlyRemoval', 'RuleTermOrder', 'RuleSelectCse', 'RuleCollectTerms', 'RulePullsubMulti', 'RulePullsubIndirect', 'RulePushMulti', 'RuleSborrow', 'RuleScarry', 'RuleIntLessEqual', 'RuleTrivialArith', 'RuleTrivialBool', 'RuleTrivialShift', 'RuleSignShift', 'RuleTestSign', 'RuleIdentityEl', 'RuleOrMask', 'RuleAndMask', 'RuleOrConsume', 'RuleOrCollapse', 'RuleAndOrLump', 'RuleShiftBitops', 'RuleRightShiftAnd', 'RuleNotDistribute', 'RuleHighOrderAnd', 'RuleAndDistribute', 'RuleAndCommute', 'RuleAndPiece', 'RuleAndZext', 'RuleAndCompare', 'RuleDoubleSub', 'RuleDoubleShift', 'RuleDoubleArithShift', 'RuleConcatShift', 'RuleLeftRight', 'RuleShiftCompare', 'RuleShift2Mult', 'RuleShiftPiece', 'RuleMultiCollapse', 'RuleIndirectCollapse', 'Rule2Comp2Mult', 'RuleSub2Add', 'RuleCarryElim', 'RuleBxor2NotEqual', 'RuleLess2Zero', 'RuleLessEqual2Zero', 'RuleSLess2Zero', 'RuleEqual2Zero', 'RuleEqual2Constant', 'RuleThreeWayCompare', 'RuleXorCollapse', 'RuleAddMultCollapse', 'RuleCollapseConstants')


def generate(name, i, rng):
    size = SIZES[i % 5]
    k = i // 5
    g = Graph(breaks=(0, 4, 8, 16, 32, 64, 128, 164)[k % 8] if k % 3 == 0 else 0)
    x = g.inp(size, 32 * (1 + rng.randrange(2048)))
    val = edge(rng, size, k)
    if name == 'RuleEarlyRemoval':
        g.mode = 4 if k % 11 == 0 else 0
        y = g.op('INT_ADD', size, x, g.const(size, val), hold=k % 9 == 0)
        for j in range(k % 4):
            g.op('COPY', size, y, pc=rng.randrange(256), hold=k % 13 == 0)
        if k % 10 == 0:
            g.op('RETURN', 0, g.const(8, 0), y)
    elif name == 'RuleTermOrder':
        code = (11, 12, 19, 21, 22, 26, 27, 28, 32, 38, 39, 40, 41, 42, 47, 49, 20)[k % 17]
        a, b = g.const(size, val), x
        if k % 11 == 0:
            a, b = b, a
        elif k % 11 == 1:
            b = g.const(size, rng.getrandbits(64))
        for j in range(1 + k % 3):
            g.op(code, 1 if code in (11, 12, 21, 22, 38, 39, 40, 41, 42) else size,
                 a, b, pc=rng.randrange(4))
    elif name == 'RuleSelectCse':
        g.mode = 8
        kind = 31 if size == 1 or k % 2 else 63
        width = size if kind == 31 else size // 2
        shift = k % (size * 8 if kind == 31 else width + 1)
        for j in range(2 + (k % 4 == 0)):
            y = g.op(kind, width, x, g.const(4, shift if k % 7 else j), pc=rng.randrange(64))
            g.op('COPY', width, y)
    elif name == 'RuleCollectTerms':
        g.op(19, size, g.op(32, size, x, g.const(size, val)), x if k % 9 else g.inp(size))
        if k % 3 == 0 and k % 9:
            g.op(19, size, g.op(19, size, x, g.const(size, val)), g.const(size, k))
        if k % 4 == 0 and k % 9:
            g.op(19, size, x, g.op(32, size, g.op(19, size, x, g.inp(size)), g.const(size, val)))
    elif name in ('RulePullsubMulti', 'RulePushMulti', 'RuleMultiCollapse'):
        g.blocks, g.edges = 4, [(0, 1), (0, 2), (1, 3), (2, 3)]
        y = g.inp(size, 0)
        if name == 'RulePullsubMulti':
            g.mode = 2
            width = max(2, size)
            half = width // 2
            ix = g.inp(width, 1 << 18)
            iy = g.inp(width, 1 << 19)
            v = g.op(60, width, ix, iy, b=3)
            g.op(63, half, v, g.const(4, half if k % 2 else 0), b=3, hold=True)
            if k % 8 == 0:
                g.op(1, width, v, b=3, hold=True)
            elif k % 5 == 0 and half >= 2:
                g.op(63, half // 2, v, g.const(4, half if k % 2 else 0), b=3, hold=True)
        else:
            if name == 'RuleMultiCollapse' and k % 2:
                a, b = x, x if k % 7 else y
            else:
                a = g.op(19, size, x, g.const(size, val), b=1)
                b = g.op(19, size, y if name == 'RulePushMulti' and k % 2 else x,
                         g.const(size, val + (k % 8 == 0)), b=2)
                if k % 10 == 1:
                    g.op(1, size, a, b=1)
            v = g.op(60, size, a, b, b=3)
            g.op(1, size, v, b=3)
    elif name in ('RulePullsubIndirect', 'RuleIndirectCollapse'):
        width = max(2, size)
        if name == 'RulePullsubIndirect':
            g.mode = 2
            width = min(width, 8) if k % 11 else width
        src = g.inp(width, 1 << 18)
        g.op(1 if name == 'RulePullsubIndirect' or k % 8 else 25, size, x, hold=True)
        v = g.op(61, width, src, g.iop(0))
        g.op(63, width // 2, v, g.const(4, 0 if k % 2 else width // 2), hold=True)
        if k % 7 == 0:
            g.op(1, width, v, hold=True)
    elif name in ('RuleSborrow', 'RuleScarry'):
        add = name == 'RuleScarry'
        y = g.const(size, val) if add or k % 3 else g.inp(size)
        flag = g.op(22 if add else 23, 1, x, y)
        term = y if add else g.op(32, size, y, g.const(size, -1))
        root = g.op(19, size, x, term)
        pair = [root, g.const(size, 1 if k % 8 == 1 else 0)]
        sign = g.op(13, 1, *(pair if k % 2 else reversed(pair)))
        for j in range(1 + k % 2):
            g.op(11 + (k + j) % 2, 1, flag, sign)
    elif name == 'RuleIntLessEqual':
        pair = [x, g.inp(size) if k % 13 == 0 else g.const(size, val)]
        g.op(14 if (k // 3) % 2 else 16, 1, *(pair if k % 2 else reversed(pair)))
    elif name == 'RuleTrivialArith':
        code = (11, 12, 13, 14, 15, 16, 26, 27, 28, 38, 39, 40, 41, 42, 43, 44)[k % 16]
        a = g.op(19, size, x, g.const(size, val))
        b = g.op(19, size, x, g.const(size, val + (k % 7 == 0))) if k % 3 else a
        g.op(code, size if 26 <= code <= 28 else 1, a, b)
    elif name == 'RuleTrivialBool':
        a = g.op(11, 1, x, g.const(size, val))
        g.op(38 + k % 3, 1, a, g.inp(1) if k % 8 == 0 else g.const(1, k % 2))
    elif name == 'RuleTrivialShift':
        code = 29 + k % 3
        amount = 0 if code == 31 or k % 2 else size * 8 + k % 4
        g.op(code, size, x, g.const(4, 1 if k % 8 == 0 else amount))
    elif name in ('RuleSignShift', 'RuleTestSign'):
        y = g.op(30 if name == 'RuleSignShift' else 31, size, x, g.const(4, size * 8 - (2 if k % 10 == 0 else 1)))
        g.op(11 + k % 2, 1, y, g.const(size, 0 if (k // 2) % 2 else -1))
        if k % 3 == 0:
            g.op(12, 1, y, g.const(size, val))
            g.op(19, size, y, x)
    elif name == 'RuleIdentityEl':
        code = (19, 26, 28, 32, 38, 40)[k % 6]
        g.op(code, size, x, g.const(size, val if k % 9 == 0 else int(code == 32 and k % 4 == 1)))
    elif name in ('RuleOrMask', 'RuleOrCollapse', 'RuleAndMask', 'RuleOrConsume'):
        g.mode = 2 if name in ('RuleAndMask', 'RuleOrConsume') else 1
        m = mask(size)
        if name == 'RuleOrConsume':
            pair = [x, g.const(size, 1 << (k % min(64, 8 * size)))]
            v = g.op(26 if k % 2 else 28, size, *(pair if k % 3 else reversed(pair)))
            g.op(27, size, v, g.const(size, m if k % 12 == 1 else m ^ (1 << (k % min(64, 8 * size)))), hold=True)
        elif name == 'RuleOrMask':
            g.op(28, size, x, g.const(size, val if k % 9 == 1 else m))
        else:
            y = g.op(27, size, x, g.const(size, val), hold=name == 'RuleAndMask')
            other = (val | rng.getrandbits(64)) if name == 'RuleOrCollapse' else (val if k % 2 else ~val)
            g.op(28 if name == 'RuleOrCollapse' else 27, size, y,
                 g.inp(size) if k % 12 == 1 else g.const(size, other), hold=True)
    elif name in ('RuleAndOrLump', 'RuleAddMultCollapse', 'RuleXorCollapse'):
        code = (26, 27, 28)[k % 3] if name == 'RuleAndOrLump' else (26 if name == 'RuleXorCollapse' else (19 if k % 2 else 32))
        y = g.op(code, size, x, g.const(size, val))
        if k % 8 == 3:
            g.op(1, size, y)
        outer = 11 + k % 2 if name == 'RuleXorCollapse' else code
        g.op(outer, 1 if outer != code else size, y, g.inp(size) if k % 10 == 9 else g.const(size, rng.getrandbits(64)))
    elif name in ('Rule2Comp2Mult', 'RuleSub2Add', 'RuleBxor2NotEqual', 'RuleCarryElim'):
        code = {'Rule2Comp2Mult': 24, 'RuleSub2Add': 20, 'RuleBxor2NotEqual': 38, 'RuleCarryElim': 21}[name]
        miss = k % 8 == 0
        if code == 24:
            y = g.op(25 if miss else 24, size, x)
        elif code == 38:
            y = g.op(39 if miss else 38, 1, g.op(11, 1, x, g.const(size, val)), g.inp(1))
        else:
            y = g.op(19 if miss else code, 1 if code == 21 else size, x,
                     g.inp(size) if code == 20 and k % 2 else g.const(size, val))
        if k % 3 == 2:
            g.op(1, 1 if code in (21, 38) else size, y)
            g.op(1, 1 if code in (21, 38) else size, y)
    elif name == 'RuleShiftBitops':
        g.mode = 1
        left = k % 2
        code = (29 if left else 30) if k % 3 else (32 if left else 63)
        sa = 1 + k % (8 * size - 1)
        bit = 1 << (size * 8 - 1) if left else 1
        y = g.op((26, 27, 28, 19, 32)[k % (5 if left else 3)], size, x, g.const(size, bit))
        amount = (1 << sa if code == 32 else (1 if code == 63 else sa))
        if code == 63 and size == 1:
            code = 30
        g.op(code, size // 2 if code == 63 else size, y, g.const(size if code == 32 else 4, amount if k % 13 else 0))
    elif name == 'RuleRightShiftAnd':
        n = 1 + k % (min(64, 8 * size) - 1)
        m = mask(size) ^ ((1 << n) - 1)
        v = g.op(27, size, x, g.const(size, m))
        g.op(30 + k % 2, size, v, g.const(4, n if k % 10 else n - 1))
    elif name == 'RuleNotDistribute':
        a = g.op(11, 1, x, g.const(size, val))
        b = g.op(15, 1, x, g.const(size, val))
        y = g.op(39 + k % 2 if k % 7 else 38, 1, a, b)
        g.op(37, 1, y)
        if k % 3 == 0:
            g.op(37, 1, y)
    elif name == 'RuleHighOrderAnd':
        g.mode = 1
        m = mask(size) ^ ((1 << (1 + k % 6)) - 1)
        y = g.op(27, size, x, g.const(size, m))
        z = g.op(19, size, y, g.const(size, val))
        if k % 3 == 0:
            z = g.op(19, size, z, y)
        g.op(27, size, z, g.const(size, m if k % 8 else m ^ 1))
    elif name in ('RuleAndDistribute', 'RuleAndCommute'):
        g.mode = 1
        m = 1 << (1 + k % 6)
        y = g.op(28, size, x, g.const(size, 1))
        if name == 'RuleAndCommute':
            y = g.op(29 if k % 2 else 30, size, y, g.const(4, 1))
        g.op(27, size, y, g.const(size, m if k % 11 else 0))
    elif name in ('RuleAndPiece', 'RuleAndZext', 'RuleAndCompare'):
        g.mode = 1
        small = max(1, size // 2)
        big = small * 2
        low = g.inp(small, 1 << 18)
        high = g.inp(small, 1 << 19)
        if name == 'RuleAndCompare':
            if size in (2, 4, 8) and k % 2:
                part = g.op(63, small, x, g.const(4, small))
                width = small
            else:
                part = g.op(17, big, low)
                width = big
            y = g.op(27, width, part, g.const(width, val if val != mask(width) else 1))
            g.op(11 + k % 2, 1, y, g.const(width, k % 8 == 0))
        else:
            part = g.op(18, big, low) if name == 'RuleAndZext' and k % 2 else g.op(62, big, high, low)
            m = mask(small)
            if name == 'RuleAndPiece' and k % 2:
                m ^= mask(big)
            g.op(27, big, part, g.const(big, m if k % 12 else 0))
    elif name == 'RuleDoubleSub':
        size = max(4, size)
        x = g.inp(size, 1 << 20)
        y = g.op(63, size // 2, x, g.const(4, k % (size // 2 + 1)))
        g.op(63, size // 4, x if k % 9 == 0 else y, g.const(4, k % (size // 4 + 1)))
        if k % 3:
            g.op(1, size // 2, y)
    elif name in ('RuleDoubleShift', 'RuleDoubleArithShift'):
        a, b = ((29, 29), (30, 30), (29, 30), (32, 29), (30, 29))[k % 5]
        if name == 'RuleDoubleArithShift':
            a = b = 31
        n = k % min(7, size * 8) + 1
        v = g.op(a, size, x, g.const(size if a == 32 else 4, 1 << n if a == 32 else n))
        g.op(b, size, v, g.inp(4) if k % 11 == 1 else g.const(4, n if a != b else k % (8 * size + 2)))
        if k % 7 == 1:
            g.op(1, size, v)
    elif name in ('RuleConcatShift', 'RuleLeftRight', 'RuleShiftPiece'):
        g.mode = 1
        small, big = max(1, size // 2), max(2, size)
        high = g.inp(small, 1 << 18)
        low = g.inp(small, 1 << 19)
        n = 8 * small
        if name == 'RuleShiftPiece':
            if k % 5 == 2 and big <= 8:
                big *= 2
            a = g.op(29, big, g.op(17 + k % 2, big, high), g.const(4, n if k % 9 else n - 1))
            b = g.op(17, big, low)
            g.op((19, 26, 28)[k % 3], big, *((a, b) if k % 2 else (b, a)))
        elif name == 'RuleConcatShift':
            v = g.op(62, big, high, low)
            g.op(30 + k % 2, big, v, g.const(4, n + k % 4 if k % 9 else n - 1))
        else:
            v = g.op(29, big, g.inp(big, 1 << 20), g.const(4, n))
            g.op(30 + k % 2, big, v, g.const(4, n))
            if k % 7 == 0:
                g.op(1, big, v)
    elif name == 'RuleShiftCompare':
        g.mode = 1
        n = 1 + k % 6
        c = (29, 30, 32, 33)[k % 4]
        if c in (30, 33):
            x = g.op(27, size, x, g.const(size, mask(size) << n))
            val >>= n
        else:
            val <<= n
        v = g.op(c, size, x, g.const(4 if c < 32 else size, 1 << n if c >= 32 else n))
        g.op(11 + (k // 4) % 2, 1, v, g.const(size, val))
        if k % 10 == 1:
            g.op(1, size, v)
    elif name == 'RuleShift2Mult':
        if k % 2:
            x = g.op(19, size, x, g.const(size, val))
        v = g.op(29, size, x, g.const(4, k % min(32, size * 8) if k % 8 else 32))
        g.op(32, size, v, g.const(size, val))
    elif name in ('RuleLess2Zero', 'RuleLessEqual2Zero'):
        a = g.const(size, 1 if k % 9 == 1 else (0 if k % 2 else -1))
        g.op(15 if name == 'RuleLess2Zero' else 16, 1, *((a, x) if (k // 2) % 2 else (x, a)))
    elif name == 'RuleSLess2Zero':
        g.mode = 1
        if k % 3 == 0:
            y = g.op(25, size, x)
        elif k % 3 == 1:
            y = g.op(27, size, x, g.const(size, mask(size) ^ 1))
        else:
            hi = (mask(size) >> 1) + 1
            low = g.op(27, size, x, g.const(size, hi - 1))
            y = g.op(28, size, low, g.const(size, hi))
        a = g.const(size, 1 if k % 8 == 3 else (-1 if k % 2 else 0))
        g.op(13, 1, *((a, y) if k % 2 else (y, a)))
    elif name in ('RuleEqual2Zero', 'RuleEqual2Constant'):
        if name == 'RuleEqual2Zero':
            term = g.op(32, size, g.inp(size, 1 << 18), g.const(size, -1)) if k % 2 else g.const(size, val)
            y = g.op(19, size, x, term)
            val = 0
        elif k % 3 == 0:
            y = g.op(25, size, x)
        elif k % 3 == 1:
            y = g.op(32, size, x, g.const(size, -1))
        else:
            y = g.op(19, size, x, g.const(size, rng.getrandbits(64)))
        g.op(11 + k % 2, 1, y, g.const(size, val))
        if k % 7 == 0:
            g.op(1, size, y)
        elif k % 4 == 0:
            g.op(12, 1, y, g.const(size, val))
    elif name == 'RuleThreeWayCompare':
        y = g.inp(size, 1 << 19)
        c = (13, 15, 43)[(k // 4) % 3]
        u = g.op(17, 4, g.op(c, 1, x, y))
        v = g.op(17, 4, g.op(c + 1, 1, x, y))
        if k % 3 == 0:
            u = g.op(19, 4, u, g.const(4, -1))
        total = g.op(19, 4, u, v)
        if k % 3 == 1:
            total = g.op(19, 4, total, g.const(4, -1))
        num = (k // 8) % 3 - (k % 3 != 2)
        rhs = g.const(4, 3 if k % 11 == 0 else num)
        g.op(11 + k % 4, 1, *((rhs, total) if (k // 4) % 2 else (total, rhs)))
    elif name == 'RuleCollapseConstants':
        ops = (11, 12, 13, 14, 15, 16, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 72, 73)
        c = ops[k % len(ops)]
        args = [g.const(size, val)]
        if c not in (24, 25, 72, 73):
            args.append(g.const(size, edge(rng, size, k // 3)))
        out = 1 if c in (11, 12, 13, 14, 15, 16, 21, 22, 23, 72, 73) else size
        g.op(c, out, *args)
        if size in (4, 8):
            c = (41, 42, 43, 44, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59)[k % 18]
            args = [g.const(size, rng.getrandbits(64))]
            if c in (41, 42, 43, 44, 47, 48, 49, 50):
                args.append(g.const(size, rng.getrandbits(64)))
            g.op(c, 1 if c < 47 else size, *args)
        if k % 5 == 1:
            g.op(33, size, g.const(size, val), g.const(size, 0))
        if k % 8 == 0:
            g.op(19, size, x, g.const(size, val))
        if k % 6 == 0:
            g.op(63, min(size, 8), g.const(16, val), g.const(4, (0, 7, 8, 256)[(k // 6) % 4]))
    else:
        raise ValueError(name)
    # Keep both live reads when the graph goes through dead-code analysis.
    if g.last and k % 7 == 3:
        width, node, block = g.last
        g.op('COPY', width, node, b=block, hold=True)
        g.op('COPY', width, node, b=block, hold=True)
    return g


POOL = ROOT / 'build/lanes/dpool/run'
STOPS = ('oppool1', 'lanedivide', 'multicse', 'shadowvar', 'deindirect', 'stackptrflow',
         'stackstall', 'redundbranch', 'blockstructure', 'constantptr', 'oppool2',
         'determinedbranch', 'unreachable', 'nodejoin', 'conditionalexe', 'condconst',
         'varnodeprops2', 'heritage2', 'directwrite2', 'activeparam2', 'deadcode2', 'beforepool2', 'lap2', 'mainloop',
         'fulltail', 'fullloop')


def first_pool():
    text = (CPP / 'coreaction.cc').read_text().split('"oppool1"', 1)[1]
    text = text.split('for(iter=conf->extra_pool_rules', 1)[0]
    return re.findall(r'actprop->addRule\( new (Rule\w+)', text)


def differing_step(classes, expected, actual):
    """Identify the first mismatched event and token, including counter-only errors."""
    if expected == actual:
        return None
    first = classes
    for step, (a, b) in enumerate(zip_longest(expected.split('|'), actual.split('|'))):
        if a and a.startswith('Q1 '):
            classes = first
        if a == 'Poppool2' or a and a.startswith('Q2 '):
            classes = ('RulePushPtr', 'RuleStructOffset0', 'RulePtrArith', 'RuleLoadVarnode', 'RuleStoreVarnode')
        if a == b:
            continue
        a, b = a or '<missing>', b or '<missing>'
        left, right = a.split(), b.split()
        index = next((i for i, pair in enumerate(zip_longest(left, right)) if pair[0] != pair[1]), 0)
        name = classes[index - 1] if left[0] == right[0] and left[0] in ('N', 'Q1', 'Q2') and 0 < index <= len(classes) else left[0]
        tokens = slice(max(index - 1, 0), index + 2)
        return (f'step {step} {name} vs {right[0]}, token {index}: '
                f'{" ".join(left[tokens])} vs {" ".join(right[tokens])}')


def fixture_commands(path, function):
    # Earlier loads own the prototype overrides, return mappings and hash
    # annotations that precede selection of the requested function.
    commands = []
    selected = None
    for com in ET.parse(path).iter('com'):
        words = (com.text or '').split()
        if not words or words[0] in ('print', 'quit'):
            continue
        if words[0].startswith('dec') and len(words) == 1:
            if selected == function:
                return commands
            continue
        if len(words) == 3 and words[0] in ('lo', 'load') and words[1] in ('fu', 'function'):
            selected = words[2]
        if len(words) == 4 and words[0] == 'map' and words[1] in ('fun', 'function'):
            selected = words[3]
        commands.append(' '.join(words))
    raise ValueError(f'{path.name} never decompiles {function}')


def fixture_rows(item, classes, through=0):
    import oracle
    filename, function = item
    path = oracle.FIXTURES / filename
    with slot('ghidra'):
        rows = execute([JUDGE, HOME, '--fixture', path, str(through)],
                       [' '.join(classes), *fixture_commands(path, function)])
    if through >= 6 and len(rows) == 4 and rows[2].startswith('S '):
        rows[1] += ' ' + rows.pop(2)[2:]
    if len(rows) != 3 or not rows[0].startswith('R ') or not rows[1].startswith('G '):
        raise RuntimeError(f'unexpected oracle output: {[s[:100] for s in rows[:4]]}')
    rows[1] = f"G {through} {rows[1][2:]}"
    return rows


def declarations(path, name):
    selected = None
    for line in fixture_commands(path, name):
        if match := re.fullmatch(r'lo(?:ad)? fu(?:nction)? (.*)', line):
            selected = match[1]
        if line.startswith('pointer setting '):
            yield 'ptr ' + line[16:]
        if match := re.fullmatch(r'override proto r(\w+) <?(?:!\[CDATA\[)?(.*?)(?:\]\]>)?', line):
            yield f'proto {int(match[1], 0)} {match[2].strip()}'
        if line.startswith('parse line '):
            yield 'decl ' + line[11:]
        if match := re.fullmatch(r'map addr ([sr])(\w+) (.+)', line):
            # A symbol mapped after a function is loaded belongs to that function.
            if selected in (None, name):
                kind = 'l' if match[1] == 'r' and selected else match[1]
                yield f'map {kind} {int(match[2], 0)} {match[3]}'


def raw_trace(item, through):
    import dspec_check
    import oracle
    filename, name = item
    path = oracle.FIXTURES / filename
    tree = ET.parse(path)
    target = tree.find('.//binaryimage').get('arch')
    with tempfile.TemporaryDirectory() as folder:
        args = dspec_check.inputs(path, name, tree, Path(folder) / 'code', aligned=True)
        result, = execute([POOL, 'raw', str(through), Path(oracle.HOME) / 'Ghidra/Processors',
                           target, *dspec_check.extras(path, name), *declarations(path, name), '--', *args], [])
        return result


def replay(item, classes, through, raw=False):
    try:
        if raw:
            import oracle
            path = oracle.FIXTURES / item[0]
            result = raw_trace(item, through)
            with slot('ghidra'):
                names, expected = execute([JUDGE, HOME, '--raw', path, str(through)],
                                          [' '.join(classes), *fixture_commands(path, item[1])])
            if names.split()[1:] != classes:
                return 'different active rule list', 0
        else:
            names, graph, expected = fixture_rows(item, classes, through)
            result, = execute([POOL], [names, graph])
        diff = differing_step(names.split()[1:], expected, result)
        if '|Q1 ' in expected:
            counts = expected.rsplit('|Q1 ', 1)[1].split('|', 2)
            return diff, sum(int(pair.split(':')[1]) for group in (counts[0], counts[1][3:]) for pair in group.split())
        return diff, expected.count('|A')
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        return str(error), 0


def check_pool(args):
    import passes
    if args.build:
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dpool', 'run', 'dpool.main', POOL],
                       cwd=ROOT, check=True)
    items = [i for i in passes.functions() if not args.rules or set(i).intersection(args.rules)]
    if not items:
        raise ValueError('no matching fixture or function')
    classes = first_pool()
    # Check registration, order and failure handling independently of fixture coverage.
    for bad in ('RuleUnported', 'RuleCollapseConstants RuleTermOrder'):
        result, = execute([POOL], ['R ' + bad, 'G 0'])
        assert result == 'U' + bad.split()[-1] + ' UnknownRule', result
    assert 'step 1 ARuleA' in differing_step([], 'I|ARuleA@0:1 x|Z', 'I|ARuleB@0:1 x|Z')
    assert 'step 2 RuleB' in differing_step(['RuleB'], 'I|Z|N 1:0', 'I|Z|N 2:0')
    start = time.monotonic()
    exact = steps = 0
    first = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for item, (diff, n) in zip(items, pool.map(lambda i: replay(i, classes, STOPS.index(args.through), args.raw), items)):
            if diff is None:
                exact += 1
                steps += n
            else:
                line = f'{item[0]} {item[1]}: {diff}'
                first = first or line
                print(line, flush=True)
    print(f'{args.through}: {exact}/{len(items)} exact functions, {steps} applications in exact traces, '
          f'{len(classes)} universal rules in {time.monotonic()-start:.2f}s')
    if first:
        print('first difference:', first)
    return int(first is not None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('rules', nargs='*')
    parser.add_argument('--cases', type=int, default=3200)
    parser.add_argument('--min-firing', type=int, default=2000)
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--through', choices=STOPS)
    parser.add_argument('--raw', action='store_true', help='start from fixture bytes and language specs, with no SSA import')
    parser.add_argument('--pool', action='store_true', help='use a diagnostic Ghidra snapshot at the first pool')
    args = parser.parse_args()
    build_judge()
    if args.raw or args.pool or args.through:
        if args.pool and (args.raw or args.through in STOPS[16:]):
            parser.error('snapshot replay is separate from --raw and ends at condconst')
        args.raw = not args.pool
        args.through = args.through or ('condconst' if args.raw else 'oppool1')
        return check_pool(args)
    if args.build:
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'drules', 'run', 'drules.main', BLOOD],
                       cwd=ROOT, check=True)
    self_check()
    start = time.monotonic()

    def run(name):
        rng = random.Random(name)
        return check(name, (generate(name, i, rng) for i in range(args.cases)))

    scores = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for score in pool.map(run, args.rules or RULES):
            print(score, flush=True)
            scores.append(score)
    print(f'{len(scores)} rules, {sum(s.cases for s in scores)} cases in {time.monotonic()-start:.2f}s')
    return int(any(s.differences or s.firing < max(1, args.min_firing) for s in scores))


if __name__ == '__main__':
    sys.exit(main())
