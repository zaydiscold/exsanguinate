"""Compare block.cc and blockaction.cc through IfcStructureBlocks.

python3 -I harness/lane.py dblocks run dblocks.main build/lanes/dblocks/structure
python3 -I harness/dblocks_check.py --count 20500 --fixtures --large --stress
"""
import argparse
import itertools
from collections import Counter, defaultdict, deque
from pathlib import Path
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import oracle
from slot import slot

BINARY = ROOT / 'build/lanes/dblocks/structure'
ENV = dict(os.environ, SLEIGHHOME=oracle.HOME)
FIXTURE = next(iter(sorted(oracle.FIXTURES.glob('*.xml'))))
FAMILIES = ('forward', 'irreducible', 'nested', 'switch', 'exits', 'self',
            'disconnected', 'parallel', 'mixed', 'diamonds')


def graph_xml(rows, incoming=None, ids=None):
    if ids is None:
        ids = range(len(rows))
    edges = [[] for _ in rows]
    for a, row in enumerate(rows):
        for i, b in enumerate(row):
            edges[b].append((a, i))
    if incoming is not None:
        for b, sources in enumerate(incoming):
            slots = defaultdict(deque)
            for a, i in edges[b]:
                slots[a].append(i)
            edges[b] = [(a, slots[a].popleft()) for a in sources]
            assert not any(slots.values())
    headers = ''.join(f'<bhead index="{i}" type="plain"/>' for i in ids)
    blocks = []
    for b, pairs in enumerate(edges):
        ins = ''.join(f'<edge end="{ids[a]}" rev="{i}"/>' for a, i in pairs)
        blocks.append(f'<block index="{ids[b]}">{ins}</block>' if ins else f'<block index="{ids[b]}"/>')
    return '<block index="0">' + headers + ''.join(blocks) + '</block>'


def generate(seed, num):
    r = random.Random((seed << 32) + num)
    kind = FAMILIES[num % len(FAMILIES)]
    n = r.randint(6, 60)
    rows = [[i + 1] for i in range(n - 1)] + [[]]
    if kind == 'forward':
        for i in range(n - 2):
            if r.random() < .55:
                rows[i].append(r.randrange(i + 2, n))
    elif kind == 'irreducible':
        for i in range(0, n - 3, 3):
            rows[i].append(i + 2)
            rows[i + 2].append(i + 1)
            if r.random() < .5:
                rows[i + 1].append(i + 3)
    elif kind == 'nested':
        for i in range(r.randint(2, (n - 2) // 2)):
            rows[i].append(n - 1 - i)
            rows[n - 2 - i] = [i]
    elif kind == 'switch':
        stop = r.randrange(4, n)
        rows[0] = list(range(1, stop))
        for i in range(1, stop):
            if r.random() < .6:
                rows[i] = [stop]
        if r.random() < .5:
            rows[0].append(stop)
    elif kind == 'exits':
        for i in range(0, n - 2, 2):
            rows[i].append(i + 2)
            rows[i + 1] = []
    elif kind == 'self':
        for i in r.sample(range(n), r.randint(1, n // 2)):
            rows[i].append(i)
    elif kind == 'disconnected':
        mid = r.randrange(2, n - 2)
        rows[mid - 1] = [0] if r.random() < .5 else []
        rows[-1] = [mid] if r.random() < .5 else []
        if r.random() < .5:
            rows[mid].append(r.randrange(mid))
    elif kind == 'parallel':
        for i in r.sample(range(n - 1), r.randint(1, n // 3)):
            rows[i].append(i + 1)
    elif kind == 'mixed':
        for i in range(n - 1):
            if r.random() < .6:
                rows[i].append(r.randrange(n))
    elif kind == 'diamonds':
        for i in range(0, n - 3, 3):
            rows[i].append(i + 2)
            rows[i + 1] = [i + 3]
    ids = r.sample(range(n * 3), n)
    incoming = [[] for _ in rows]
    for a, row in enumerate(rows):
        r.shuffle(row)
        for b in row:
            incoming[b].append(a)
    for pred in incoming:
        r.shuffle(pred)
    return f'{kind}-{num}', graph_xml(rows, incoming, ids)


def stress(seed):
    for n in range(1, 4):
        possible = [list(p) for d in range(3) for p in itertools.product(range(n), repeat=d)]
        for i, rows in enumerate(itertools.product(possible, repeat=n)):
            yield f'tiny-{n}-{i}', graph_xml(rows)
    r = random.Random(seed)
    for i in range(500):
        n = r.randint(2, 32)
        rows = [r.sample(range(n), r.randint(0, min(n, 4))) for _ in range(n)]
        yield f'arbitrary-{i}', graph_xml(rows)


def large():
    for n in (1024, 2048):
        rows = [[i + 1] for i in range(n - 1)] + [[]]
        yield f'linear-{n}', graph_xml(rows)
        for i in range(0, n - 3, 3):
            rows[i] = [i + 1, i + 2]
            rows[i + 1] = [i + 3]
        yield f'diamonds-{n}', graph_xml(rows)
        for i in range(0, n - 3, 3):
            rows[i] = [i + 1, i + 3]
            rows[i + 2] = [i]
        yield f'loops-{n}', graph_xml(rows)


def invoke(exe, data, measure=False):
    cmd = (['/usr/bin/time', '-l'] if measure else []) + [str(exe)]
    with tempfile.TemporaryFile('w+') as stdin, tempfile.TemporaryFile('w+', errors='replace') as stdout:
        stdin.write(data)
        stdin.seek(0)
        res = subprocess.run(cmd, stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, text=True, timeout=60, env=ENV)
        stdout.seek(0)
        output = stdout.read()
    if res.returncode:
        raise RuntimeError((exe, res.returncode, output[-500:], res.stderr[-500:]))
    if measure:
        metrics = {k: int(v) for v, k in re.findall(
            r'(\d+)\s+(instructions retired|peak memory footprint|maximum resident set size)', res.stderr)}
        if len(metrics) != 3:
            raise RuntimeError(res.stderr)
        print(exe.name, metrics, flush=True)
    return output


def compact(s):
    return re.sub(r'>\s+<', '><', s.strip())


def compare(want, got):
    if len(want) != len(got):
        raise AssertionError((len(want), len(got)))
    return [i for i, (a, b) in enumerate(zip(want, got)) if compact(a) != compact(b)]


def mutations(want):
    edits = [('type="copy"', 'type="plain"'), ('altindex="', 'altindex="9'), ('rev="', 'rev="9')]
    changed = list(want)
    planted = []
    for old, new in edits:
        for i, s in enumerate(want):
            if i not in planted and old in s:
                changed[i] = s.replace(old, new, 1)
                planted.append(i)
                break
    if len(planted) != len(edits) or compare(want, changed) != sorted(planted):
        raise AssertionError('mutation check failed')
    print('Detected exactly 3 planted differences at', sorted(planted), flush=True)


REJECTIONS = Counter()


def batch(cases, measure=False, plant=False):
    with tempfile.TemporaryDirectory(prefix='dblocks-') as folder:
        tmp = Path(folder)
        commands = [f'load test file {FIXTURE}']
        for i, (_, data) in enumerate(cases):
            (tmp / f'i{i}').write_text(data)
            commands.append(f'structure blocks {tmp}/i{i} {tmp}/o{i}')
        commands.append('quit')
        with slot('ghidra'):
            log = invoke(oracle.JUDGE, '\n'.join(commands) + '\n', measure)
        expected = []
        for i, (name, data) in enumerate(cases):
            path = tmp / f'o{i}'
            if not path.exists() or not path.stat().st_size:
                part = log.partition(commands[i + 1])[2].partition('[decomp]>')[0]
                error = part.strip()
                if error != 'Could not finish collapsing block structure':
                    raise RuntimeError((name, part[:400], data[:500]))
                expected.append('ERROR Error.NoCollapse')
                REJECTIONS[error] += 1
                continue
            expected.append(path.read_text())
        if plant:
            mutations(expected)
        actual = invoke(BINARY, ''.join(data + '\n' for _, data in cases), measure).splitlines()
        bad = compare(expected, actual)
        for i in bad[:2]:
            a, b = compact(expected[i]), compact(actual[i])
            pos = next((j for j, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            print(cases[i][0], 'first difference', pos, 'C++', a[max(pos-60, 0):pos+100],
                  'Blood', b[max(pos-60, 0):pos+100], flush=True)
        return [cases[i][0] for i in bad]



def from_export(graph, raw, saved):
    """Ghidra exports edges in incoming order. Recover outgoing slots independently."""
    vertices = graph.split('Command=AddVertices,')[1].split('*END_COLUMNS')[0]
    records = re.findall(r'^\s*(\d+) (\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+)\s*$', vertices, re.M)
    if not records:
        raise ValueError('no vertices')
    ids = [int(v[2]) for v in records]
    lookup = {index: i for i, index in enumerate(ids)}
    incoming = [[] for _ in records]
    rows = [[] for _ in records]
    edges = graph.split('Command=AddEdges,')[1].split('*END_COLUMNS')[0]
    for src, dst in re.findall(r'^(\d+) (\d+)$', edges, re.M):
        a, b = lookup[int(src)], lookup[int(dst)]
        rows[a].append(b)
        incoming[b].append(a)
    branches = {}
    for section in re.split(r'^Basic Block ', raw, flags=re.M)[1:]:
        branch = re.findall(r'goto Block_(\d+):.*? if .*? else Block_(\d+):', section)
        if branch:
            true, false = branch[-1]
            branches[int(section.split()[0])] = [lookup[int(false)], lookup[int(true)]]
    tables = {}
    if saved.exists():
        for table in re.findall(r'<jumptable>.*?</jumptable>', saved.read_text(), re.S):
            jt = ET.fromstring(table)
            tables[int(jt.find('addr').get('offset'), 0)] = list(dict.fromkeys(
                int(dest.get('offset'), 0) for dest in jt.findall('dest')))
    for i, (nout, nin, index, _, stop) in enumerate(records):
        if len(rows[i]) != int(nout) or len(incoming[i]) != int(nin):
            raise ValueError('degree mismatch')
        if len(rows[i]) < 2:
            continue
        order = branches.get(int(index))
        if order is None:
            by_address = {int(records[b][3], 16): b for b in rows[i]}
            order = [by_address[addr] for addr in tables.get(int(stop, 16), []) if addr in by_address]
        if Counter(order) != Counter(rows[i]):
            raise ValueError(f'unknown outgoing order for block {index}, {nout} outputs')
        rows[i] = order
    return graph_xml(rows, incoming, ids)


def fixture_jobs(path):
    setup = []
    pending = False
    for node in ET.parse(path).iter('com'):
        command = (node.text or '').strip()
        if not command or command.startswith(('quit', 'print')):
            continue
        if command.startswith(('lo fu ', 'load function ')):
            if pending:
                yield setup.copy()
            pending = True
        if command in ('dec', 'decompile'):
            yield setup.copy()
            setup.append(command)
            pending = False
        else:
            setup.append(command)
    if pending:
        yield setup


def fixtures():
    files = sorted(oracle.FIXTURES.glob('*.xml'))
    jobs = [(path, i, commands) for path in files for i, commands in enumerate(fixture_jobs(path))]
    covered = set()
    with tempfile.TemporaryDirectory(prefix='cfg-') as folder:
        tmp = Path(folder)
        for base in range(0, len(jobs), 20):
            group = jobs[base:base+20]
            script = []
            for j, (path, _, commands) in enumerate(group):
                script += [f'load test file {path}', *commands, 'break start heritage', 'decompile',
                           f'graph controlflow {tmp}/g{j}', 'print raw', f'save {tmp}/s{j}', 'clear architecture']
            with slot('ghidra'):
                log = invoke(oracle.JUDGE, '\n'.join(script + ['quit', '']))
            for j, (path, i, _) in enumerate(group):
                name = f'{path.name}-{i}'
                graph = tmp / f'g{j}'
                saved = tmp / f's{j}'
                raw = log.partition(f'[decomp]> graph controlflow {graph}')[2].partition(
                    '[decomp]> print raw')[2].partition('[decomp]> ')[0]
                if not graph.exists():
                    raise RuntimeError((name, log.partition(f'graph controlflow {graph}')[2][:200]))
                try:
                    data = from_export(graph.read_text(), raw, saved)
                except ValueError as err:
                    raise ValueError(name, err) from err
                graph.unlink()
                saved.unlink(missing_ok=True)
                covered.add(path)
                yield name, data
    print(f'{len(jobs)} fixture graphs from {len(covered)}/{len(files)} files', flush=True)
    if len(covered) != len(files):
        raise AssertionError(set(files) - covered)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=1987)
    parser.add_argument('--start', type=int, default=0)
    parser.add_argument('--count', type=int, default=20500)
    parser.add_argument('--batch', type=int, default=500)
    parser.add_argument('--fixtures', action='store_true')
    parser.add_argument('--stress', action='store_true')
    parser.add_argument('--large', action='store_true')
    args = parser.parse_args()
    if args.batch <= 0 or args.start < 0 or args.count < 0:
        parser.error('batch must be positive and start and count nonnegative')
    start = time.monotonic()
    total = 0
    bad = []
    sizes = Counter()
    for k in range(0, args.count, args.batch):
        cases = [generate(args.seed, args.start + i) for i in range(k, min(args.count, k + args.batch))]
        sizes.update(data.count('<bhead ') for _, data in cases)
        bad += batch(cases, plant=k == 0 and len(cases) >= 10)
        total += len(cases)
        if total % 2500 == 0 or bad:
            print(f'{total} generated, {len(bad)} differences, {time.monotonic()-start:.1f}s', flush=True)
    trees = total - sum(REJECTIONS.values())
    if sizes:
        print('generated sizes', min(sizes), 'through', max(sizes), 'blocks')
    print(trees, 'generated trees, rejections', dict(REJECTIONS), flush=True)
    if args.count >= 20500 and trees < 20000:
        raise AssertionError('fewer than 20,000 generated trees to compare')
    if args.stress:
        cases = list(stress(args.seed))
        for k in range(0, len(cases), args.batch):
            bad += batch(cases[k:k + args.batch])
        total += len(cases)
        print(len(cases), 'additional graphs, cumulative rejections', dict(REJECTIONS), flush=True)
    before = sum(REJECTIONS.values())
    if args.fixtures:
        cases = list(fixtures())
        if not cases:
            raise AssertionError('no fixture graphs')
        bad += batch(cases)
        total += len(cases)
    if args.large:
        cases = list(large())
        bad += batch(cases, measure=True)
        total += len(cases)
    if before != sum(REJECTIONS.values()):
        raise AssertionError('a fixture or large graph failed to produce a tree')
    print(f'{total} graphs, {len(bad)} differences, {time.monotonic()-start:.1f}s', bad[:10])
    print(total - sum(REJECTIONS.values()), 'oracle trees, rejections', dict(REJECTIONS))
    return int(bool(bad))


if __name__ == '__main__':
    raise SystemExit(main())
