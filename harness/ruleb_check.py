"""Single-rule differential checks for ruleaction.cc in universalAction order.

python3 -I harness/ruleb_check.py [--build] [RuleSubCancel ...]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from math import ceil
from pathlib import Path
import random
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rule_check import CPP, Graph, ROOT, JUDGE, HOME, SIZES, check, compare, edge, execute, mask
from slot import slot

BINARY = ROOT / 'build/lanes/drulesb/run'
RULES = re.findall(r'"(Rule\w+)" =>', (ROOT / 'source/pkg/drulesb/rules.blood').read_text())


def generate(rule, i, rng):
    name = rule[4:]
    s = SIZES[i % 5]
    k = i // 5
    miss = k % 7 == 0
    shared = k % 11 == 1
    g = Graph(breaks=rng.choice([0, 0, 0, 8, 32, 128]))
    g.ops = rng.randrange(128)
    op, c, inp = g.op, g.const, g.inp
    addr = (64 + i) * 128
    val = edge(rng, s, k)
    x = inp(s, addr)
    t = SIZES[i % 4]
    n = t * 2
    a = inp(t, addr + 32)
    b = inp(n, addr + 64)
    ext = 17 + k % 2

    def sub(x, w=t, off=0):
        return op(63, w, x, c(rng.choice((1, 2, 4, 8)), off))

    def pair(x, y):
        return (x, y) if rng.getrandbits(1) else (y, x)

    if name == 'PropagateCopy':
        v = c(s, val) if k % 3 == 0 else x
        y = op(1, s, inp(s, free=True) if miss else v)
        op(19, s, y, y if k % 4 == 2 else c(s, val))
        if shared:
            op(1, s, y)
        if k % 5 == 0:
            op(10, 0, c(8, 0), y)
    elif name == 'Piece2Zext':
        y = op(62, s + t, c(t, (val or 1) if miss else 0), x if k % 2 else c(s, val))
        if shared:
            op(1, s + t, y)
            op(1, s + t, y)
    elif name == 'SubZext':
        n = (2, 4, 8)[i % 3]
        t = n // 2
        v = sub(inp(n, addr + 96), t, rng.randrange(t + 1))
        if k % 2:
            v = op(30, t, v, c(4, rng.randrange(8*t)))
        op(17, n + int(miss), v)
        if shared:
            op(1, t, v)
    elif name == 'BoolNegate':
        code = rng.choice((11, 12, 13, 14, 15, 16, 41, 42, 43, 44))
        v = op(code, 1, x, c(s, val))
        op(37, 1, v)
        if miss or shared:
            op(1 if miss else 37, 1, v)
    elif name == 'DumptyHump':
        v = op(62, n, a, c(t, val) if k % 3 else inp(t))
        if miss:
            sub(v, min(t + 1, n), 0)
        else:
            w = rng.choice((1, t))
            sub(v, w, rng.choice((0, t)) + rng.randrange(t - w + 1))
        if shared:
            op(1, n, v)
    elif name in ('SubExtComm', 'SubCancel'):
        if name == 'SubCancel' and k % 3 == 0:
            v = op(27, n, b, c(n, mask(t) + int(miss)))
            sub(v)
        else:
            v = op(ext, n, a)
            if miss:
                sub(op(1, n, v))
            elif name == 'SubCancel':
                sub(v, rng.choice((t, 1, n-1)), 0)
            else:
                sub(v, rng.choice((t, 1, t+1)), rng.randrange(t))
        if shared:
            op(1, n, v)
    elif name == 'DivOpt':
        g.mode = 1
        divisor = rng.choice((3, 5, 9, 11, 13, 17, 19, 23, 31, 37, 41, 47))
        shift = divisor.bit_length()
        magic = ((1 << (8*t + shift)) + divisor - 1) // divisor
        wide = op(ext, n, a)
        magic = rng.choice((0, 1)) if miss else magic
        factor = c(n, magic) if n <= 8 else op(62, n, c(t, magic >> 64), c(t, magic))
        prod = op(32, n, wide, factor)
        v = sub(prod, t, t)
        q = op(30 + k % 2, t, v, c(4, shift))
        if shared:
            op(30, t, q, c(4, 8*t-1))
            op(1, t, v)
    elif name == 'CondNegate':
        cond = op(11, 1, x, c(s, val))
        if shared:
            op(1, 1, cond)
        op(5, 0, c(8, rng.randrange(256)), cond, flip=not miss)
    elif name == 'SubNormal':
        off = rng.randrange(t+1)
        shift = rng.choice((8*rng.randrange(n+1), 8*t + rng.randrange(8*t), 8*t))
        v = op(30 + k % 2, n, b, inp(4) if miss else c(4, shift))
        sub(v, t, off)
        if shared:
            op(1, n, v)
    elif name == 'ModOpt':
        div = c(s, val) if k % 3 else inp(s)
        q = op(33 + k % 2, s, x, div)
        neg = c(s, -val) if k % 3 else op(24, s, div)
        p = op(32, s, *pair(neg, q))
        op(19, s, *pair(p, inp(s) if miss else x))
        if shared:
            op(19, s, x, p)
    elif name == 'SubCommute':
        code = rng.choice((19, 25, 26, 27, 28, 29, 32, 33, 34, 35, 36))
        if code >= 33:
            part = 17 + (code % 2 == 0)
            v = op(code, n, op(part, n, a), op(part, n, inp(t)))
        elif code == 29:
            v = op(code, n, op(17, n, a), c(4, val))
        elif code == 25:
            v = op(code, n, b)
        else:
            v = op(code, n, b, b if k % 3 else c(n, val))
        y = sub(v, rng.choice((1, t)), rng.randrange(t+1) if 25 <= code <= 28 else 0)
        if miss:
            op(17, n, y)
        if shared:
            op(1, n, v)
    elif name in ('ZextEliminate', 'ZextSless', 'SlessToLess'):
        signed = name != 'ZextEliminate'
        g.mode = int(name == 'SlessToLess')
        v = op(17, n, a)
        if shared:
            op(1, n, v)
        value = mask(n) if miss else val & (mask(t) >> signed)
        if not signed and t == 8 and not miss:
            value = 0
        op(rng.choice((13, 14) if signed else (11, 12, 15, 16)), 1, *pair(v, c(n, value)))
    elif name == 'BitUndistribute':
        code = rng.choice((17, 18, 29, 30, 31))
        if code < 19:
            u, v = op(code, n, a), op(18 if code == 17 and miss else 17 if miss else code, n, inp(t))
        else:
            u, v = op(code, n, b, c(4, val)), op(code, n, inp(n), c(4, val + miss))
        op(26 + k % 3, n, u, v)
        if shared:
            op(1, n, u)
    elif name in ('BooleanDedup', 'BooleanUndistribute', 'BoolZext', 'BooleanNegate', 'Logic2Bool'):
        u = op(11, 1, x, c(s, val))
        v = op(15, 1, a, c(t, val))
        if shared:
            op(1, 1, u)
        if name == 'BooleanNegate':
            op(11 + k % 2, 1, u, c(1, 2 if miss else i % 2))
        elif name == 'Logic2Bool':
            op(26 + k % 3, 1, u, c(1, 2) if miss else (v if i % 2 else c(1, k % 2)))
        elif name == 'BoolZext':
            prod = op(32, n, op(17, n, u), c(n, -1 + miss))
            if k % 3 == 0:
                op(19, n, prod, c(n, 1))
            elif k % 3 == 1:
                op(11 + i % 2, 1, prod, c(n, rng.choice((0, -1))))
            else:
                prod2 = op(32, n, op(17, n, v), c(n, -1))
                op(rng.choice((26, 27, 28)), n, *pair(prod, prod2))
        else:
            other = op(13, 1, b, c(n, val))
            code = 39 + k % 2
            comp = k % 3 == 1
            y = inp(1) if miss else (op(37, 1, u) if comp else u)
            left = op(code, 1, *pair(u, v))
            if name == 'BooleanUndistribute':
                right = op(79-code if comp else code, 1, *pair(y, other))
                op(11 + i % 2, 1, left, right)
            else:
                right = op(code, 1, *pair(y, other))
                op(code if comp else 39 + i % 2, 1, left, right)
    elif name == 'ConcatCommute':
        v = op(26 + k % 3, t, a, inp(t) if miss else c(t, val))
        op(62, n, *pair(v, inp(t)))
        if shared:
            op(1, t, v)
    elif name in ('ConcatZext', 'ZextCommute', 'ZextShiftZext', 'ConcatLeftShift'):
        v = op(18 if miss else 17, n, a)
        if shared:
            op(1, n, v)
        if name == 'ConcatZext':
            op(62, n + s, v, x)
        elif name == 'ZextCommute':
            op(30, n, v, c(4, val) if k % 2 else inp(4))
        elif name == 'ConcatLeftShift':
            op(62, n + s, x, op(29, n, v, c(4, t*8)))
        else:
            if k % 2:
                v = op(29, n, v, c(4, rng.randrange(t*8+1)))
            op(17, n * 2, v)
    elif name == 'ShiftAnd':
        g.mode = 1
        code = 29 + k % 2 if k % 3 else 32
        sa = rng.randrange(1, min(s*8, 64))
        bits = (mask(s) >> sa) if code != 30 else (mask(s) << sa)
        v = op(27, s, x, c(s, 0 if miss else bits))
        op(code, s, v, c(8, (1 << sa) if code == 32 else sa))
        if shared:
            op(1, s, v)
    elif name == 'ConcatZero':
        y = op(62, s + t, x, c(t, (val or 1) if miss else 0))
        if shared:
            op(1, s+t, y)
            op(1, s+t, y)
    elif name == 'ShiftSub':
        shift = rng.randrange(t+1)
        v = op(29, n, b, c(4, shift*8 + miss))
        sub(v, t, rng.randrange(shift, t+1))
        if shared:
            op(1, n, v)
    elif name == 'HumptyDumpty':
        width = rng.choice((1, t))
        off = rng.randrange(n-t-width+1)
        v = sub(b, width, off)
        op(62, width+t, sub(b, t, off+width-int(miss)), v)
        if shared:
            op(1, width, v)
    elif name == 'HumptyOr':
        g.mode = 1
        u, v = (inp(s), inp(s)) if k % 3 == 0 else (c(s, val), c(s, ~val if k % 2 else val))
        left = op(27, s, *pair(x, u))
        right = op(27, s, *pair(inp(s) if miss else x, v))
        op(28, s, left, right)
        if shared:
            op(1, s, left)
    elif name == 'NegateIdentity':
        y = op(25, s, x)
        op(26 + k % 3, s, *pair(y, inp(s) if miss else x))
        if shared:
            op(28, s, y, x)
    elif name == 'PositiveDiv':
        g.mode = 1
        u = op(27, s, x, c(s, mask(s) >> 1))
        op(34 + 2*(k % 2), s, u, c(s, mask(s) if miss else (val & (mask(s) >> 1)) or 1))
    elif name in ('DivTermAdd', 'DivTermAdd2'):
        signed = name == 'DivTermAdd' and k % 2
        wide = op(17 + signed, n, a)
        factor = c(n, val) if n <= 8 else op(17, n, c(t, val))
        v = sub(op(32, n, wide, factor), t, t)
        if name == 'DivTermAdd2':
            diff = op(19, t, *pair(a, op(32, t, v, c(t, -1))))
            y, z = op(30, t, diff, c(4, 1)), v
        else:
            y = op(30 + signed, t, v, c(4, rng.randrange(1, 8*t))) if k % 3 else v
            z = a
        op(19, t, *pair(y, inp(t) if miss else z))
        if shared:
            op(1, t, y)
    elif name == 'SignForm':
        v = op(18, n, a)
        sub(v, t, t - int(miss))
        if shared:
            op(1, n, v)
    elif name == 'SignForm2':
        factor = op(17, n, inp(t)) if k % 2 else c(n, val & mask(t))
        prod = op(32, n, *pair(op(18, n, a), factor))
        v = sub(prod, t, t)
        if shared:
            op(1, t, v)
        op(31, t, v, c(4, 8*t-1-miss))
    elif name == 'DivChain':
        code = 33 + k % 2
        first = 30 if code == 33 and k % 3 else code
        v = op(first, s, x, c(s, rng.choice((1, 2, 3))))
        op(code, s, v, c(s, 0 if miss else rng.choice((1, 2, 3, 5))))
        if shared:
            op(1, s, v)
    elif name in ('SignDiv2', 'SignNearMult', 'SignMod2nOpt', 'SignMod2Opt', 'SignMod2nOpt2'):
        bits = s*8
        sign = op(31, s, x, c(4, bits-1))
        if shared:
            op(1, s, sign)
        if name in ('SignNearMult', 'SignMod2nOpt'):
            amount = rng.randrange(1, min(bits, 64))
            corr = op(30, s, sign, c(4, bits-amount))
            plus = op(19, s, *pair(x, corr))
            if name == 'SignNearMult':
                op(27, s, plus, c(s, -(1 << amount) + miss))
            else:
                low = op(27, s, plus, c(s, (1 << amount)-1+miss))
                op(19, s, *pair(low, op(32, s, corr, c(s, -1))))
        else:
            adjusted = op(19, s, *pair(x, op(32, s, sign, c(s, -1))))
            if name == 'SignDiv2':
                op(31, s, adjusted, c(4, 1+miss))
            elif name == 'SignMod2Opt':
                op(19, s, *pair(sign, op(27, s, adjusted, c(s, 1+miss))))
            else:
                even = op(27, s, adjusted, c(s, -2+miss))
                op(19, s, *pair(x, op(32, s, even, c(s, -1))))
    elif name in ('LessEqual', 'LessNotEqual', 'FloatRange'):
        strict = name == 'LessNotEqual' or (name == 'FloatRange' and i % 2)
        floating = name == 'FloatRange'
        cmp = (43 if floating else 13 + 2*(k % 2)) + strict
        eq = (41 + strict) if floating else (12 if strict else 11 + i % 2)
        other = inp(s) if k % 3 else c(s, val)
        v = op(cmp, 1, *pair(x, other))
        u = op(eq, 1, *pair(inp(s) if miss else x, other))
        op(39 if strict else 40, 1, *pair(v, u))
        if shared:
            op(1, 1, v)
    elif name == 'LessOne':
        v = op(15 + k % 2, 1, x, c(s, 2 if miss else 1-k % 2))
        if shared:
            op(37, 1, v)
            op(1, 1, v)
    elif name == 'RangeMeld':
        cmp = rng.choice((13, 14, 15, 16))
        v = op(cmp, 1, x, c(s, val))
        hi = rng.getrandbits(64) & mask(s)
        other = inp(s) if miss else x
        if k % 3 == 0:
            u = op(37, 1, op(cmp, 1, other, c(s, val)))
        elif k % 3 == 1:
            u = op(cmp, 1, other, c(s, hi))
        else:
            u = op(11, 1, other, c(s, val))
        op(40 if k % 3 == 2 else 39 + i % 2, 1, *pair(v, u))
        if shared:
            op(1, 1, v)
    elif name == 'Piece2Sext':
        v = op(31, s, x, c(4, 8*s-1-miss))
        op(62, 2*s, v, x)
        if shared:
            op(1, s, v)
    elif name == 'PopcountBoolXor':
        g.mode = 1
        u = op(11, 1, x, c(s, val))
        if k % 3:
            y = op(15, 1, a, c(t, val))
            u = op(28, 1, u, c(1, 2) if k % 2 else op(29, 1, y, c(4, rng.randrange(1, 8))))
        count = op(72, 1, u)
        op(27, 1, count, c(1, 1+miss))
        if shared:
            op(1, 1, count)
    elif name in ('XorSwap', 'NegateNegate', 'OrCompare', 'LzcountShiftBool'):
        if name == 'XorSwap':
            v = op(26, s, *pair(x, inp(s)))
            op(26, s, *pair(v, inp(s) if miss else x))
        elif name == 'NegateNegate':
            v = op(24 if miss else 25, s, x)
            op(25, s, v)
        elif name == 'OrCompare':
            v = op(28, s, x, inp(s))
            for j in range(1+int(shared)):
                op(11 + (k+j) % 2, 1, v, c(s, int(miss)))
        else:
            v = op(73, s, x)
            op(30+k % 2, s, v, c(4, (s*8).bit_length()-1+miss))
        if shared and name != 'OrCompare':
            op(1, s, v)
    elif name == 'FloatSign':
        absolute = k % 2
        m = mask(s)
        bits = (m >> 1) if absolute else m ^ (m >> 1)
        v = op(26 + absolute, s, x, c(s, bits ^ miss))
        y = op(rng.choice((47, 48, 49, 50)), s, *pair(v, inp(s)))
        if shared:
            op(26, s, y, c(s, (m ^ (m >> 1)) ^ miss))
            op(1, s, v)
    elif name == 'FloatCast':
        first, second = rng.choice(((54, 55), (55, 56), (55, 55)))
        v = op(54 if miss else first, n, a)
        op(56 if miss else second, s, v)
        if shared:
            op(1, n, v)
    elif name == 'IgnoreNan':
        nan = op(46, 1, x)
        cmp = op(rng.choice((41, 42, 43, 44)), 1, *pair(inp(s) if miss else x, c(s, val)))
        if i % 3 == 1:
            cmp = op(37, 1, cmp)
        if k % 2:
            nan = op(37, 1, nan)
        if i % 4 == 1:
            nan = op(40-k % 2, 1, nan, op(46, 1, inp(s)))
        op((11+i % 2) if k % 3 == 2 else 40-k % 2, 1, *pair(nan, cmp))
        if shared:
            op(1, 1, nan)
    elif name == 'Unsigned2Float':
        v = op(30, s, x, c(4, 1+miss))
        if k % 2 and s > 1:
            bit = op(17, s, op(27, 1, sub(x, 1), c(1, 1)))
        else:
            bit = op(27, s, x, c(s, 1))
        width = rng.choice((4, 8))
        cast = op(54, width, op(28, s, *pair(v, bit)))
        op(47, width, cast, cast)
        if shared:
            op(1, width, cast)
    elif name == 'Int2FloatCollapse':
        g.blocks = 4
        g.edges = [(0, 1), (0, 2), (1, 3), (2, 3)]
        width = rng.choice((4, 8))
        cmp = op(13, 1, x, c(s, 0)) if k % 2 else op(13, 1, c(s, -1), x)
        op(5, 0, c(8, 512), cmp, flip=miss)
        block = 1 + k % 2
        wide = op(17, max(s+1, 8), x, b=block)
        unsigned = op(54, width, wide, b=block)
        signed = op(54, width, x, b=3-block)
        args = (unsigned, signed) if block == 1 else (signed, unsigned)
        op(60, width, *args, b=3)
        if shared:
            op(1, width, unsigned, b=block)
    elif name == 'SwitchSingle':
        g.blocks, g.edges = 2, [(0, 1)]
        dest = c(s, val) if k % 2 else x
        op(6, 0, dest)
        if not miss:
            g.table(0, [256 + i % 128] * (1 + k % 5))
    elif name == 'ConditionalMove':
        triangle = k % 4 == 1
        g.blocks = 3 if triangle else 4
        g.edges = [(0, 2), (0, 1), (1, 2)] if triangle else [(0, 1), (0, 2), (1, 3), (2, 3)]
        cond = op(11, 1, x, c(s, val))
        test = op(37, 1, cond) if triangle and k % 3 else cond
        op(5, 0, c(8, 256), test, flip=bool(i % 2))
        if triangle:
            l, size = cond, 1
            r = op(13, 1, a, c(t, val), b=1)
        elif k % 4 == 0:
            size = s
            l = op(1, s, c(s, i % 2), b=1)
            r = op(1, s, c(s, k % 3 == 0), b=2)
        else:
            size = 1
            side = 1 + k % 2
            mid = op(19, s, x, c(s, val), b=side)
            expr = op(15, 1, mid, c(s, rng.getrandbits(64)), b=side)
            const = op(1, 1, c(1, i % 2), b=3-side)
            l, r = (expr, const) if side == 1 else (const, expr)
            if shared:
                op(1, s, mid, b=side)
        op(60, size, l, inp(size) if miss else r, b=g.blocks-1)
    elif name == 'TransformCpool':
        refs = [c(8, val)] + [c(8, rng.getrandbits(64)) for _ in range(k % 4)]
        y = op(68, s, x, *refs, transformed=miss)
        if shared:
            op(1, s, y)
            op(1, s, y)
    else:
        raise ValueError(rule)
    return g


def corruptions():
    name = 'RulePiece2Zext'
    rng = random.Random(name)
    lines = [generate(name, i, rng).line(name) for i in range(10, 17)]
    with slot('ghidra'):
        expected = execute([JUDGE, HOME], lines)
    actual = execute([BINARY], lines)
    if compare(expected, actual):
        raise RuntimeError('corruption control differed')
    actual[1] = actual[1].replace(':17 ', ':18 ', 1)
    actual[3] = actual[3].split('|', 1)[1]
    actual[5] = actual[5].replace('Z1:', 'Z0:')
    hits = [i for i, _, _ in compare(expected, actual)]
    if hits != [2, 4, 6]:
        raise RuntimeError(f'planted 2,4,6, detected {hits}')
    print('planted opcode, missing application and count at 2,4,6. Detected', hits)


def registrations():
    source = (CPP / 'coreaction.cc').read_text()
    names = re.findall(r'new (Rule\w+)\(', source)
    expected = names[names.index('RuleTransformCpool'):names.index('RuleOrCompare')+1]
    expected += ['RuleNegateNegate', 'RuleConditionalMove', 'RuleFloatCast', 'RuleIgnoreNan',
                 'RuleUnsigned2Float', 'RuleInt2FloatCollapse']
    if RULES != expected:
        raise RuntimeError('registration order differs from universalAction')
    blood = (ROOT / 'source/pkg/drulesb/rules.blood').read_text()
    codes = re.findall(r'Rule.new\(name, \[([\d, ]*)\]', blood)
    with slot('ghidra'):
        rows = execute([JUDGE, HOME, *RULES], [])
    for name, values, row in zip(RULES, codes, rows, strict=True):
        actual = list(map(int, values.split(','))) if values else list(range(74))
        if row.split()[0] != name or list(map(int, row.split()[1:])) != actual:
            raise RuntimeError(f'opcode mismatch for {name}')


def sign_form_changes(lines):
    # ruleaction.cc returns zero even on success. No PIECE occurs in these
    # graphs, so Piece2Zext gives a second, unchanged serialization of the input.
    controls = [line.replace('RuleSignForm2 ', 'RulePiece2Zext ', 1) for line in lines]
    with slot('ghidra'):
        rows = execute([JUDGE, HOME], controls + lines)
    hits = 0
    for i, (control, result) in enumerate(zip(rows[:len(lines)], rows[len(lines):], strict=True)):
        initial = control[control.index(' B0 '):]
        final = result[result.index(' B0 '):]
        if 'A' in control or 'A' in result or 'Z0:1:0:' not in result:
            raise RuntimeError(f'unexpected control or application at SignForm2 case {i+1}')
        expected = initial
        if (i // 5) % 7:
            source = re.search(r':18 u\d+:\d+/\d+,(i\d+:\d+)', initial)
            expected, count = re.subn(r'(:31 u\d+:\d+/\d+,)u\d+:\d+/\d+(,c4:\d+)$',
                                      lambda m: m[1] + source[1] + m[2], initial)
            if count != 1:
                raise RuntimeError(f'missing final arithmetic shift at SignForm2 case {i+1}')
        if final != expected:
            raise RuntimeError(f'SignForm2 case {i+1} expected {expected}, got {final}')
        hits += initial != final
    return hits


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('rules', nargs='*')
    p.add_argument('--jobs', type=int, default=3)
    p.add_argument('--cases', type=int, default=3200)
    p.add_argument('--build', action='store_true')
    p.add_argument('--min-share', type=float, default=0.60,
                   help='minimum share of firing graphs per rule, with a floor of 2000')
    opts = p.parse_args()
    if not 0 < opts.min_share < 1 or opts.cases <= 0 or opts.jobs <= 0:
        p.error('expected 0 < min-share < 1 and positive cases and jobs')
    if opts.build:
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'drulesb', 'run',
                        'drulesb.main', BINARY], cwd=ROOT, check=True)
    start = time.monotonic()
    registrations()
    corruptions()
    minimum = max(2000, ceil(opts.cases * opts.min_share))
    print(f'Minimum {minimum} firing cases per rule and at least one near miss')

    def run(name):
        rng = random.Random(name)
        lines = [generate(name, i, rng).line(name) for i in range(opts.cases)]
        if len(set(lines)) != len(lines):
            raise RuntimeError(f'duplicate graphs for {name}')
        score = check(name, lines, BINARY)
        changes = sign_form_changes(lines) if name == 'RuleSignForm2' else None
        return score, changes

    scores = []
    with ThreadPoolExecutor(opts.jobs) as pool:
        failures = []
        for score, changes in pool.map(run, opts.rules or RULES):
            print(score, flush=True)
            scores.append(score)
            measured = score.firing
            if changes is not None:
                print(f'  {changes} verified input changes, {score.cases-changes} unchanged. '
                      'Zero-return rule excluded from firing totals.', flush=True)
                measured = changes
            if score.differences or measured < minimum or measured == score.cases:
                failures.append(score.name)
    print(f'{len(scores)} rules, {sum(s.cases for s in scores)} cases, '
          f'{sum(s.applications for s in scores)} applications in {time.monotonic()-start:.2f}s')
    print(f'{sum(minimum <= s.firing < s.cases and not s.differences for s in scores)} '
          'rules reached the reported firing threshold')
    if failures:
        print('Failed checks for ' + ', '.join(failures), file=sys.stderr)
    return int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
