"""Check whole-value rules and ActionConditionalExe against Ghidra. Run with --build."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import random
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_check as rc
from rule_check import ROOT, HOME, CPP, Graph, edge, mask

RAM = 3
WORK = ROOT / 'build/lanes/dflow'
JUDGE = WORK / 'judge'
BLOOD = WORK / 'run'
RULES = ['RuleSubvar' + s for s in ('Zext', 'Subpiece', 'Sext', 'And', 'CompZero', 'Shift')]


def build_judge():
    WORK.mkdir(parents=True, exist_ok=True)
    src = ROOT / 'harness/rule_judge.cc'
    extra = src.with_name('dflow_judge.cc')
    objects = sorted(p for p in (ROOT / 'build/oracle/obj').glob('*.o') if p.name != 'consolemain.o')
    if JUDGE.exists() and all(p.stat().st_mtime_ns < JUDGE.stat().st_mtime_ns for p in [src, extra, Path(__file__), *objects]):
        return
    body = src.read_text()
    # The C++ space operand is a process pointer. Use the shared judge’s x86 RAM index.
    changes = [
        ('graph.read(in, fd, mode);', 'graph.read(in, fd, mode);\n' + extra.read_text()),
        ("} else if (kind == 'J') {", """} else if (kind == 'Y') {
        unsigned addr, count, unit;
        in >> addr >> count >> unit;
        auto types = fd.getArch()->types;
        auto dt = types->getTypeArray(count,types->getTypeChar(unit));
        fd.getArch()->symboltab->getGlobalScope()->addSymbol("buffer_"+to_string(addr),dt,Address(space,addr),Address());
      } else if (kind == 'D') {
        unsigned id, kind, unit, count;
        in >> id >> kind >> unit >> count;
        auto types = fd.getArch()->types;
        auto dt = (kind == 6 || kind == 7) ? types->getTypeChar(unit) : types->getBase(unit,TYPE_UINT);
        if (kind == 2) dt = types->getTypeArray(count,dt);
        if (kind == 3 || kind == 5) {
          auto name = string("Record_") + to_string(unit) + "_" + to_string(count);
          auto existing = types->findByName(name);
          if (!existing) {
            auto rec = types->getTypeStruct(name);
            vector<TypeField> fields;
            for (unsigned i=0;i<count;++i) fields.emplace_back(i*unit,i*unit,"f"+to_string(i),dt);
            types->setFields(fields,rec,count*unit,unit,0);
            existing = rec;
          }
          dt = existing;
        }
        if (kind == 4 || kind == 5 || kind == 7) dt = types->getTypePointer(8,dt,1);
        vars.at(id)->updateType(dt);
      } else if (kind == 'J') {"""),
        ("auto v = fd.newUniqueOut(size, p);", """auto v = (hold & 32)
            ? fd.newVarnodeOut(size, Address(space, hold >> 7), p) : fd.newUniqueOut(size, p);
          if (hold & 64) v->setAddrForce();"""),
        ("if (kind == 'C') vars.push_back", """if (kind == 'R')
          vars.push_back(fd.setInputVarnode(fd.newVarnode(size, Address(space,offset))));
        else if (kind == 'C') vars.push_back"""),
        ("if (hold & 1) v->setAutoLiveHold();", """if (hold & 1) v->setAutoLiveHold();
          if (hold & 8) v->setPrecisLo();
          if (hold & 16) v->setPrecisHi();"""),
        ("fd.opSetInput(p, vars.at(arg), i);", """if (i == 0 && (code == CPUI_LOAD || code == CPUI_STORE)) {
            if (vars.at(arg)->getOffset() != spaceId(space)) throw runtime_error("unknown memory space");
            fd.opSetInput(p,fd.newVarnodeSpace(space),i);
          } else fd.opSetInput(p, vars.at(arg), i);"""),
    ]
    for before, after in changes:
        assert body.count(before) == 1, before
        body = body.replace(before, after)
    subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__',
                    '-DOPACTION_DEBUG', '-I', CPP, '-x', 'c++', '-', '-x', 'none',
                    *objects, '-lz', '-o', JUDGE], input=body, text=True, check=True)

def subvar(name, i, rng):
    phi = i % 13 == 1
    g = Graph(4, [(0, 1), (0, 2), (1, 3), (2, 3)], mode=2) if phi else Graph(mode=2)
    block = 3 if phi else 0
    narrow, wide = rng.choice([(1, 2), (1, 4), (2, 4), (3, 4), (1, 8), (2, 8), (4, 8), (4, 16)])
    inp = lambda size: g.inp(size, 4096 + i * 64 + g.count * 32)
    miss = i % 9 == 0
    if name in ('RuleSubvarCompZero', 'RuleSubvarShift'):
        g.mode = 1
        a = inp(narrow)
        x = g.op(rng.choice([11, 12, 13, 14, 15, 16]), 1, a, g.const(narrow, edge(rng, narrow, i)))
        width = 1 if name.endswith('Shift') else rng.choice([1, 2, 4, 8])
        if width > 1:
            x = g.op(17, width, x)
        sa = rng.randrange(1, width * 8)
        x = g.op(29, width, x, g.const(4, sa))
        for _ in range(rng.randrange(5)):
            x = g.op(rng.choice([26, 28]), width, x, g.const(width, rng.choice([0, 1 << sa]) if name.endswith('Shift') else 0))
        if name.endswith('Shift'):
            y = g.op(30, 1, x, g.const(4, sa - int(miss)), b=block)
        else:
            y = g.op(rng.choice([11, 12]), 1, x, g.const(width, 1 if miss else rng.choice([0, 1 << sa])), b=block)
        g.op(37, 1, y, b=block, hold=True)
        return g
    sext = name.endswith('Sext')
    ext = 18 if sext else 17
    if sext:
        g.mode = 1
    direct = name.endswith("Subpiece") and i % 7 == 2 and not phi
    x = inp(wide) if direct else g.op(ext, wide, inp(narrow))
    if phi:
        y = g.op(ext, wide, inp(narrow), b=2)
        x = g.op(60, wide, x, y, b=3)
    op = lambda c, w, *xs, **kw: g.op(c, w, *xs, b=block, **kw)
    if name.endswith('And'):
        x = op(27, wide, x, g.const(wide, mask(narrow) ^ (2 * int(miss))))
    for j in range(rng.randrange(1, 14)):
        c = rng.choice([1, 25, 26, 27, 28, 31] if sext else [1, 19, 25, 26, 27, 28, 32])
        k = edge(rng, narrow, i + j)
        if name.endswith('And') and i % 4 and c in (27, 28):
            c = rng.choice([19, 26])
        if not sext and c in (27, 32):
            k |= 1
        if not sext and c == 28:
            k &= ~1
        if sext and k >> (narrow * 8 - 1):
            k |= ~mask(narrow)
        if c in (1, 25):
            x = op(c, wide, x)
        elif c == 31:
            x = op(c, wide, x, g.const(4, rng.randrange(8 * narrow)))
        else:
            x = op(c, wide, x, g.const(wide, k))
    if i % 5 == 1:
        op(63, narrow, x, g.const(4, 0), hold=True)
    if miss:
        x = op(20, wide, x, g.const(wide, 1))
    if i % 17 == 3:
        op(10, 0, g.const(8, 0), x)
    elif i % 17 == 4:
        g.mode = 1
        op(7, 0, g.const(8, 0), x)
    elif i % 11 == 0:
        op(rng.choice([11, 12, 15, 16]), 1, x, g.const(wide, rng.randrange(1 << (8 * narrow))), hold=True)
    else:
        offset = 0
        if not sext and i % 6 == 5 and wide <= 8:
            offset = rng.randint(1, wide - narrow)
            x = op(29, wide, x, g.const(4, 8 * offset))
        y = op(63, narrow, x, g.const(4, offset))
        op(1, narrow, y, hold=True)
    return g


def transforms(name, i, rng):
    miss = i % 7 == 0
    phi = name == 'RuleSplitFlow' or (name == 'RuleSubfloatConvert' and i % 11 == 2)
    g = Graph(4, [(0, 1), (0, 2), (1, 3), (2, 3)]) if phi else Graph()
    inp = lambda w: g.inp(w, 64 * i + g.count * 32)
    b = 3 if phi else 0
    op = lambda c, w, *xs, **kw: g.op(c, w, *xs, b=b, **kw)
    lo, hi = rng.sample([1, 2, 3, 4, 8], 2) if i % 3 else [rng.choice([1, 2, 4, 8])] * 2
    w = lo + hi
    if name == 'RuleDumptyHumpLate':
        x = inp(lo)
        if i % 2:
            x = op(1, lo, x)
        y = op(62, w, inp(hi), x, hold=i % 11 == 0)
        if i % 3:
            y = op(62, w + hi, inp(hi), y)
        if i % 5 == 0:
            op(1, w if i % 3 == 0 else w + hi, y)
        size, offset = rng.choice([(lo, 0), (hi, lo), (1, lo - 1), (1, lo + hi - 1)])
        if miss:
            size, offset = 2, lo - 1
        v = op(63, size, y, g.const(4, offset), hold=i % 4 == 1)
        op(1, size, v)
    elif name == 'RuleSplitFlow':
        a = g.op(62, w, inp(hi), inp(lo), b=1)
        if i % 4 == 0:
            y = g.op(17, w, inp(lo), b=2)
        elif i % 4 == 1:
            y = g.const(w, edge(rng, w, i))
        elif i % 4 == 2:
            y = g.op(29, w, g.op(17, w, inp(hi), b=2), g.const(4, lo * 8), b=2)
        else:
            y = g.op(62, w, inp(hi), inp(lo), b=2)
        v = op(60, w, a, y)
        op(63, hi, v, g.const(4, lo))
        if miss:
            op(19, w, v, g.const(w, 2))
        for j in range(rng.randrange(5)):
            v = op(rng.choice([26, 27, 28]), w, v, g.const(w, edge(rng, w, i + j)))
        op(63, lo, v, g.const(4, 0))
        if i % 3 == 1:
            c = rng.choice([29, 30, 31])
            op(c, w, v, g.const(4, (hi if c == 29 else lo) * 8 + i % 5))
    else:
        width = rng.choice([8, 10, 16])
        v = g.op(55, width, inp(4))
        if phi:
            v = op(60, width, v, g.op(54, width, inp(2), b=2))
        for j in range(rng.randrange(1, 9)):
            c = rng.choice([1, 47, 48, 49, 50, 51, 52, 53, 57, 58, 59])
            if 47 <= c <= 50:
                other = op(55, width, inp(4)) if width != 8 or j % 2 else g.const(width, edge(rng, width, i + j))
                v = op(c, width, v, other)
            else:
                v = op(c, width, v)
        if miss:
            op(19, width, v, g.const(width, 0))
        if i % 3 == 0:
            op(rng.choice([41, 42, 43, 44]), 1, v, op(55, width, inp(4)))
        if i % 7 == 3:
            op(46, 1, v)
        op(rng.choice([55, 56]), 4, v)
    return g


GENERATORS = {name: transforms for name in ('RuleSplitFlow', 'RuleSubfloatConvert', 'RuleDumptyHumpLate')}
RULES.extend(GENERATORS)

def memory(name, i, rng):
    g = Graph()
    n = rng.choice([1, 2, 3, 4, 8])
    base = 65536 + i * 128
    miss = i % 7 == 0
    if name == 'RuleDoubleOut':
        lo = g._add('R', n, base)
        hi = g._add('R', n, base + n + int(i % 11 == 0))
        x = g.op(62, n * 2, hi, lo)
        if i % 3 == 0:
            g.op(1, n, lo)
        if i % 4 == 1:
            g.op(1, n, hi)
        if i % 5 == 1:
            g.op(62, n * 2, hi, lo)
        g.op(26 if miss else rng.choice([19, 20, 32, 33]), 2 * n, x, g.const(2 * n, edge(rng, 2 * n, i)))
        return g
    h = rng.choice([1, 2, 4, 8])
    p = g.inp(8, base)
    d = edge(rng, 8, i)
    if i % 2:
        a = g.op(19, 8, p, g.const(8, d))
        b = g.op(19, 8, p, g.const(8, d + n + int(miss)))
    else:
        a = p
        b = g.op(19, 8, p, g.const(8, n + int(miss)))
    load = name == 'RuleDoubleLoad'
    if not load:
        value = g.inp(n + h)
        pieces = [g.op(63, n, value, g.const(4, 0), hold=8 if i % 19 else 0),
                  g.op(63, h, value, g.const(4, n), hold=16)]
    reads = {}
    trim = i % 3 == 2
    for j, k in enumerate(rng.choice([(0, 1), (1, 0)])):
        if j:
            if i % 13 == 1:
                g.op(3, 0, g.const(8, RAM), p, g.inp(1))
            elif i % 13 == 2:
                g.op(7, 0, g.const(8, 0))
            else:
                g.op(1, 8, p)
        ptr = (a, b)[k]
        if load:
            reads[k] = g.op(2, h + int(trim) if k else n, g.const(8, RAM), ptr)
        else:
            g.op(3, 0, g.const(8, RAM), ptr, pieces[k])
    if load:
        if trim:
            reads[1] = g.op(63, h, reads[1], g.const(4, 0))
        g.op(62, h + n, reads[1], reads[0])
    return g


for rule in ('RuleDoubleLoad', 'RuleDoubleStore', 'RuleDoubleOut'):
    GENERATORS[rule] = memory
    RULES.append(rule)

FORMS = ('logical', 'equal1', 'equal2', 'equal3', 'less', 'threeway', 'left', 'right',
         'add', 'sub', 'mult', 'phi', 'copy', 'indirect', 'mark', 'multconst', 'addconst')


def double_in(name, i, rng):
    form = FORMS[i % len(FORMS)]
    miss = (i // len(FORMS)) % 9 == 0
    n = rng.choice([1, 2, 3, 4, 8] if form not in ('equal3', 'less', 'addconst', 'multconst') else [1, 2, 3, 4])
    w = n * 2
    graph = {'equal1': (4, [(0, 2), (0, 1), (1, 2), (1, 3)]),
             'threeway': (5, [(0, 1), (0, 4), (1, 3), (1, 2), (2, 3), (2, 4)]),
             'phi': (4, [(0, 1), (0, 2), (1, 3), (2, 3)]),
             'less': (3, [(0, 1), (0, 2)])}
    g = Graph(*graph.get(form, ()))
    base = 65536 + 128 * i
    x = g.op(1 if miss else 19, w, g.inp(w, base), *([] if miss else [g.const(w, edge(rng, w, i))]))
    l = g.op(63, n, x, g.const(4, 0), hold=8 if form != 'mark' and not miss else 0)
    h = g.op(63, n, x, g.const(4, n), hold=16 if form != 'mark' and not miss else 0)
    y = g.inp(w, base + 32)
    a = g.op(63, n, y, g.const(4, 0))
    b = g.op(63, n, y, g.const(4, n))
    k = edge(rng, n, i)
    low = high = None
    if form == 'logical':
        c = rng.choice([26, 27, 28])
        if i % 2:
            a, b = g.const(n, k), g.const(n, edge(rng, n, i + 1))
        low, high = g.op(c, n, l, a), g.op(c, n, h, b)
    elif form == 'equal1':
        for block, x1, x2 in [(0, h, b), (1, l, a)]:
            test = g.op(11, 1, x1, x2, b=block)
            g.op(5, 0, g.const(8, 0), test, b=block)
    elif form == 'equal2':
        c = rng.choice([11, 12])
        g.op(39 if c == 11 else 40, 1, g.op(c, 1, h, b), g.op(c, 1, l, a))
    elif form == 'equal3':
        g.op(rng.choice([11, 12]), 1, g.op(27, n, h, l), g.const(n, mask(n)))
    elif form == 'less':
        args = [h, g.const(n, k)]
        rng.shuffle(args)
        test = g.op(rng.choice([13, 14, 15, 16]), 1, *args)
        g.op(5, 0, g.const(8, 0), test)
    elif form == 'threeway':
        for block, c, x1, x2 in [(0, rng.choice([13, 15]), h, b), (1, 11, h, b), (2, 15, l, a)]:
            test = g.op(c, 1, x1, x2, b=block)
            g.op(5, 0, g.const(8, 0), test, b=block)
    elif form in ('left', 'right'):
        sa = rng.randrange(8 * n)
        left = form == 'left'
        low = g.op(29 if left else 30, n, l, g.const(4, sa))
        high = g.op(29 if left else rng.choice([30, 31]), n, h, g.const(4, sa))
        cross = g.op(30 if left else 29, n, l if left else h, g.const(4, 8 * n - sa))
        merged = g.op(rng.choice([19, 26, 28]), n, high if left else low, cross)
        if left:
            high = merged
        else:
            low = merged
    elif form in ('add', 'addconst', 'sub'):
        neg = lambda v: g.op(32, n, v, g.const(n, mask(n)))
        if form == 'addconst':
            a, b = g.const(n, k), g.const(n, edge(rng, n, i + 2))
        sub = form == 'sub'
        low = g.op(19, n, l, neg(a) if sub else a)
        flag = g.op(15, 1, low, l) if form == 'addconst' else g.op(15 if sub else 21, 1, l, a)
        carry = g.op(17, n, flag)
        high = g.op(19, n, g.op(19, n, h, neg(b) if sub else b), neg(carry) if sub else carry)
    elif form in ('mult', 'multconst'):
        small = form == 'multconst'
        wide = g.op(32, w, g.op(17, w, l), g.const(w, k) if small else g.op(17, w, a))
        low = g.op(63, n, wide, g.const(4, 0))
        carry = g.op(63, n, wide, g.const(4, n))
        cross = g.op(32, n, h, g.const(n, k) if small else a)
        if not small:
            cross = g.op(19, n, cross, g.op(32, n, l, b))
        high = g.op(19, n, carry, cross)
    elif form == 'phi':
        low = g.op(60, n, l, a, b=3)
        high = g.op(60, n, h, b, b=3)
    elif form in ('copy', 'indirect'):
        if form == 'indirect':
            effect = g.ops
            g.op(7, 0, g.const(8, 0))
        for part, addr in [(l, base), (h, base + n)]:
            if form == 'copy':
                g.op(1, n, part, hold=(addr << 7) | 96)
            else:
                g.op(61, n, part, g.iop(effect), hold=(addr << 7) | 32)
    if low is not None and (i % 2 or form == 'phi'):
        g.op(62, w, high, low, b=3 if form == 'phi' else 0)
    return g


GENERATORS['RuleDoubleIn'] = double_in
RULES.append('RuleDoubleIn')

def predicate(name, i, rng):
    w = rng.choice([1, 2, 4, 8, 16])
    double = i % 3 == 2
    edges = [(0, 1), (0, 2), (1, 3), (2, 3)]
    if double:
        edges.extend([(3, 4), (3, 5), (4, 6), (5, 6)])
    g = Graph(7 if double else 4, edges)
    x, y = g.inp(w, i * 64 + 1024), g.inp(w)
    miss = i % 8 == 0
    eq = rng.choice([11, 12])
    flag = g.op(eq, 1, x, g.const(w, 0))
    flip = rng.choice([True, False])
    g.op(5, 0, g.const(8, 0), flag, flip=flip)
    slot = int((eq == 12) != flip)
    if i % 3 == 0:
        slot ^= miss
    def phi(b, zero, val):
        args = [g.op(1, w, g.const(w, 0), b=b + 1 + zero), val]
        return g.op(60, w, *args[::1 - 2 * zero], b=b + 3)
    a = phi(0, slot, y)
    if double:
        neg = rng.choice([False, True])
        if neg:
            flag = g.op(37, 1, flag, b=3)
        g.op(5, 0, g.const(8, 0), flag, b=3)
        b = phi(3, 1 ^ slot ^ flip ^ neg ^ miss, x)
    elif i % 3 == 1:
        b = phi(0, 1 ^ slot ^ miss, x)
    else:
        b = x
    args = [a, b]
    rng.shuffle(args)
    g.op(rng.choice([26, 28]), w, *args, b=6 if double else 3)
    return g


GENERATORS['RuleOrPredicate'] = predicate
RULES.append('RuleOrPredicate')

def describe(g, v, kind, unit, count=1):
    g.parts.append(f'D {v} {kind} {unit} {count}')
    return v


def typed(name, i, rng):
    g = Graph()
    pos = i * 128 + 4096
    inp = lambda w: g.inp(w, pos + 32 * g.count)
    miss = i % 7 == 0
    unit, count = rng.choice([(1, 2), (1, 4), (1, 8), (2, 2), (2, 3), (2, 4), (4, 2)])
    w = unit * count
    if name == 'RuleExpandLoad':
        w = rng.choice([2, 4, 8])
        n = rng.choice([1, w // 2])
        ptr = describe(g, inp(8), 4, w)
        off = w if miss else (0 if i % 3 else rng.randint(0, w - n))
        if off or i % 2:
            ptr = g.op(19, 8, ptr, g.const(8, off))
        x = g.op(2, n, g.const(8, RAM), ptr)
        if i % 3 == 1:
            g.op(1, n, x)
        else:
            for j in range(1 + i % 4):
                y = g.op(27, n, x, g.const(n, edge(rng, n, i + j)))
                g.op(rng.choice([11, 12]), 1, y, g.const(n, edge(rng, n, i + j + 1)))
    elif name == 'RuleSplitCopy':
        if miss:
            x = inp(w)
        elif i % 3 == 1:
            x = g.op(1, w, inp(w))
        elif i % 3 == 2:
            x = g.op(62, w, g.const(w // 2, edge(rng, w // 2, i)), g.const(w // 2, edge(rng, w // 2, i + 1)))
        else:
            x = g.const(w, rng.getrandbits(8 * w))
        y = describe(g, g.op(1, w, x, pc=i), rng.choice([2, 3]), unit, count)
        if i % 4:
            g.op(26, w, y, g.const(w, pos))
    elif name == 'RuleSplitStore':
        ptr = describe(g, inp(8), 4 if i % 2 else 5, unit, count)
        x = g.const(w, edge(rng, w, i)) if i % 2 or i % 4 == 0 else inp(w)
        if miss:
            x = g.op(19, w, inp(w), g.const(w, 1))
        g.op(3, 0, g.const(8, RAM), ptr, x)
    else:
        ptr = describe(g, inp(8), 5, unit, count)
        y = g.op(2, w, g.const(8, RAM), ptr)
        if i % 2:
            y = g.op(1, w, y)
        if miss or i % 5:
            g.op(19 if miss else 26, w, y, g.const(w, edge(rng, w, i)))
    return g


for rule in ('RuleSplitCopy', 'RuleSplitStore', 'RuleExpandLoad', 'RuleSplitLoad'):
    GENERATORS[rule] = typed
    RULES.append(rule)


def conditional(name, i, rng):
    merge = i % 4 == 0
    edges = [(0, 1), (0, 2), (1, 3), (2, 3), (3, 4), (3, 5)]
    if i % 5 == 0:
        edges[2], edges[3] = edges[3], edges[2]
    if merge:
        edges.extend([(4, 6), (5, 6)])
    g = Graph(7 if merge else 6, edges)
    pos = i * 256 + 4096
    inp = lambda w: g.inp(w, pos + g.count * 32)
    w = rng.choice([2, 4, 8])
    a, b = inp(w), inp(w)
    test = g.op(11, 1, a, g.const(w, 0)) if i % 2 else inp(1)
    g.op(5, 0, g.const(8, 512), test, flip=bool(i % 3))
    x = g.op(60, w, a, b, b=3)
    form = i % 6
    if form == 1:
        x = g.op(1, w, x, b=3)
    if form == 2:
        w //= 2
        x = g.op(63, w, x, g.const(4, rng.choice([0, w])), b=3)
    if form == 3:
        x = g.op(19, w, a, g.const(w, edge(rng, w, i)), b=3)
    if form == 4:
        x = g.op(1, w, b, b=3)
    if i % 9 == 0:
        test = inp(1)
    elif i % 2:
        test = g.op(12, 1, a, g.const(w, 0), b=3)
    elif i % 3:
        test = g.op(37, 1, test, b=3)
    g.op(5, 0, g.const(8, 1280), test, b=3, flip=bool(i % 7))
    for block in [4, 5]:
        if not merge and i % 7 == 0:
            g.op(10, 0, g.const(8, 0), x, b=block)
        else:
            g.op(26, w, x, g.const(w, edge(rng, w, i + block)), b=block)
    if merge:
        if i % 8 == 0:
            g.op(60, w, x, inp(w), b=6)
        g.op(1, w, x, b=6)
    return g


GENERATORS['ActionConditionalExe'] = conditional
RULES.append('ActionConditionalExe')



def strings(name, i, rng):
    g = Graph()
    heap = name == 'RuleStringStore'
    unit = rng.choice([1, 2, 4])
    size = rng.randint(4, 13)
    base = 0x10000 + i * 128
    start = rng.choice([0, 0, 1, 3])
    if heap:
        ptr = describe(g, g.inp(8, base), 7, unit)
    else:
        g.parts.append(f'Y {base} {size + start + 2} {unit}')
    order = list(range(size))
    if i % 4 == 1:
        rng.shuffle(order)
    chars = {}
    term = g.inp(8, base + 32) if heap and i % 11 == 4 else None
    for k in order:
        x = rng.randint(32, 126)
        if i % 13 == 7 and k == 1:
            x = {1: 0x80, 2: 0xdfff, 4: 0x110000}[unit]
        if i % 13 == 6 and k < 2:
            x = {1: (0xc2, 0xa5), 2: (0xd83d, 0xdca1), 4: (0x1f4a1, 0x77)}[unit][k]
        if k == 3 and i % 17 == 3:
            g.op(2, 1, g.const(8, RAM), g.inp(8, base + 64))
        if (i % 3 and k == size - 1) or (i % 8 == 0 and k == 2):
            x = 0
        off = k + start
        if heap:
            p = ptr
            if off or term is not None:
                idx = g.const(8, off)
                if term is not None:
                    idx = g.op(19, 8, term, idx)
                p = describe(g, g.op(65, 8, ptr, idx, g.const(8, unit)), 7, unit)
            g.op(3, 0, g.const(8, RAM), p, g.const(unit, x))
        else:
            chars[k] = describe(g, g.op(1, unit, g.const(unit, x), hold=32 | ((base + off * unit) << 7)), 6, unit)
    if not heap and i % 5 == 2:
        g.op(26, unit, chars[2], g.const(unit, 1))
        pair = g.op(62, 2 * unit, chars[1], chars[0])
        g.op(19, 2 * unit, pair, g.const(2 * unit, 1))
    return g


for rule in ('RuleStringCopy', 'RuleStringStore'):
    GENERATORS[rule] = strings
    RULES.append(rule)


def corruption_check():
    g = Graph(mode=2)
    x = g.op(17, 4, g.inp(1))
    g.op(63, 1, x, g.const(4, 0), hold=True)
    line = g.line('RuleSubvarZext')
    masks, row = rc.execute([JUDGE, HOME], [line])[0].split('|', 1)
    actual = rc.execute([BLOOD], [line + ' ' + masks] * 7)
    assert actual == [row] * 7 and row.startswith('A')
    actual[1] = actual[1].replace('i1:', 'f1:', 1)
    actual[3] = actual[3].split('|', 1)[1]
    actual[5] = actual[5].replace(':17 ', ':18 ', 1)
    found = [i for i, _, _ in rc.compare([row] * 7, actual)]
    assert found == [2, 4, 6], found
    print('Corruptions caught at rows', found, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--cases', type=int, default=3600)
    parser.add_argument('--jobs', type=int, default=3)
    parser.add_argument('rules', nargs='*')
    args = parser.parse_args()
    build_judge()
    rc.JUDGE = JUDGE
    if args.build:
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dflow', 'run', 'dflow.main', BLOOD],
                       cwd=ROOT, check=True)
    start = time.monotonic()
    corruption_check()

    def check(name):
        rng = random.Random(name)
        lines = [GENERATORS.get(name, subvar)(name, i, rng).line(name) for i in range(args.cases)]
        assert len(set(lines)) == len(lines)
        score = rc.check(name, lines, BLOOD)
        print(score, flush=True)
        return score

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        scores = list(pool.map(check, args.rules or RULES))
    print(f'{len(scores)} targets, {sum(s.cases for s in scores)} graphs, '
          f'{sum(s.firing for s in scores)} firing, {sum(s.applications for s in scores)} applications, '
          f'{sum(s.differences for s in scores)} differences in {time.monotonic() - start:.2f}s')
    return int(any(s.differences or not 2000 <= s.firing < s.cases for s in scores))


if __name__ == '__main__':
    sys.exit(main())
