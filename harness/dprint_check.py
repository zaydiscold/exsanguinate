"""Byte comparisons against the stock print C command. Run with python3 -I."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle
from dcore_check import functions
from heldout_check import CLANG, LLVM, macho_text
from slot import slot

ROOT = oracle.ROOT
WORK = ROOT / 'build/lanes/dprint'
JUDGE = WORK / 'judge'
PRINT = WORK / 'print'
CPP = oracle.FIXTURES.parent / 'cpp'
SOURCES = ROOT / 'build/parallel/bench/source'
ARCH = {'x86_64': 'x86:LE:64:default:gcc', 'arm64': 'AARCH64:LE:64:v8A:default'}
NAMES = dict(enumerate('basic graph copy goto multi-goto list condition if while-do do-while switch infinite'.split(), 75))
NAMES.update(enumerate(('namespace', 'prototype-type', 'comment', 'string', 'equate', 'enum', 'character',
                        'implied-field', 'negate-token', 'address-of-cast', 'subpiece-field', 'subpiece-cast',
                        'subpiece-functional', 'spacebase', 'array-ptrsub', 'struct-ptrsub', 'union-ptrsub',
                        'relative-ptrsub', 'array-access', 'dereference', 'functional-extension', 'hidden-extension',
                        'extension-cast', 'constructor', 'label', 'comma-condition', 'else-if', 'else-brace',
                        'overflow-loop', 'for', 'initializer', 'default'), 90))


def build():
    WORK.mkdir(exist_ok=True, parents=True)
    objects = sorted(x for x in (ROOT / 'build/oracle/obj').glob('*.o') if x.name != 'consolemain.o')
    source = ROOT / 'harness/dprint_judge.cc'
    if not JUDGE.exists() or any(x.stat().st_mtime > JUDGE.stat().st_mtime for x in [source, *objects]):
        subprocess.run(['clang++', '-std=c++11', '-O2', '-w', '-arch', 'arm64', '-D__TERMINAL__',
                        '-DOPACTION_DEBUG', f'-I{CPP}', source, *objects, '-lz', '-o', JUDGE], check=True)
    if not PRINT.exists() or any(x.stat().st_mtime > PRINT.stat().st_mtime
                                 for name in ('dprint', 'demit', 'dtypes', 'dcore', 'dblocks')
                                 for x in (ROOT / 'source/pkg' / name).rglob('*.blood')):
        subprocess.run([sys.executable, '-I', ROOT / 'harness/lane.py', 'dprint', 'run',
                        'dprint.main', PRINT], check=True, cwd=ROOT)


@dataclass
class Result:
    key: str
    expected: bytes
    actual: bytes
    loops: int = 0
    recovered: int = 0


def compare(rows):
    return {r.key for r in rows if r.expected != r.actual}


def self_test(rows):
    sample = [Result(r.key, r.expected, r.actual) for r in rows if r.actual == r.expected][:7]
    if len(sample) < 3:
        raise ValueError('need three independent outputs')
    selected = [sample[0], sample[len(sample)//2], sample[-1]]
    selected[0].actual = b' ' + selected[0].actual
    selected[1].actual = selected[1].actual.replace(b'(', b'[', 1)
    selected[2].actual = selected[2].actual[:-1]
    found = compare(sample)
    if found != {s.key for s in selected}:
        raise AssertionError(found)
    print('deliberate differences', len(found), sorted(found), flush=True)


def verify_failure(path, setup, timeout=60):
    script = [f'load test file {path}', *setup, 'decompile', 'print C', 'quit']
    with slot('ghidra'), tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out:
        inp.write(('\n'.join(script)+'\n').encode())
        inp.seek(0)
        proc = subprocess.run([oracle.JUDGE], stdin=inp, stdout=out, stderr=subprocess.PIPE,
                              timeout=timeout, env=dict(os.environ, SLEIGHHOME=oracle.HOME))
        out.seek(0)
        output = out.read()
    error = re.search(rb'Low-level ERROR: ([^\n]+)', output)
    if not proc.returncode and b'}\n[decomp]> quit' in output:
        return None
    if proc.returncode or not error or b'print C\nExecution error: No function selected' not in output:
        raise RuntimeError(('unconfirmed judge failure', setup, output[-500:]))
    return error[1].decode()


def batch(path, calls, stages=False, unavailable=None, seconds=8, flat=False):
    commands = [f'load test file {path}']
    for _, setup in calls:
        commands.extend(setup)
        if stages:
            commands.extend(['break start structuretransform', 'break start finalstructure', 'zloopstate'])
        else:
            commands.append('decompile')
        commands.extend(['snapshot flat', 'print C flat'] if flat else ['snapshot', 'print C'])
    with slot('ghidra'), tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out:
        inp.write(('\n'.join([*commands, 'quit']) + '\n').encode())
        inp.seek(0)
        try:
            proc = subprocess.run([JUDGE], stdin=inp, stdout=out, stderr=subprocess.PIPE,
                                  timeout=30 if stages else seconds, env=dict(os.environ, SLEIGHHOME=oracle.HOME))
        except subprocess.TimeoutExpired:
            if unavailable is None or stages or seconds > 8:
                raise
            proc = None
        out.seek(0)
        data = out.read()
    if proc is not None:
        if proc.returncode:
            raise RuntimeError((calls[0][0], proc.returncode, proc.stderr[-400:], data[-250:]))
        return compare_batch(path, calls, stages, unavailable, data, flat)

    # A prompt following print C is the commit point for one complete result.
    # Preserve all completed records, then isolate the one still in progress.
    prefix = data.rsplit(b'[decomp]> ', 1)[0]
    completed = prefix.count(b'[decomp]> print C\n')
    rows, hits = [], set()
    if completed:
        end = prefix.rindex(b'[decomp]> print C\n')
        boundary = data.index(b'[decomp]> ', end + 1)
        rows, hits = compare_batch(path, calls[:completed], False, unavailable, data[:boundary])
    if completed < len(calls):
        key, setup = calls[completed]
        try:
            reason = verify_failure(path, setup, timeout=8)
        except subprocess.TimeoutExpired:
            reason = 'stock console timeout (8s)'
        if reason is None:
            extra, seen = batch(path, [calls[completed]], seconds=60)
            rows.extend(extra)
            hits.update(seen)
        else:
            print('stock Ghidra produced no C within budget', key, reason, flush=True)
            unavailable[key] = reason
        if completed + 1 < len(calls):
            extra, seen = batch(path, calls[completed+1:], unavailable=unavailable)
            rows.extend(extra)
            hits.update(seen)
    return rows, hits


def compare_batch(path, calls, stages, unavailable, data, flat=False):
    snapshot = b'snapshot flat\n' if flat else b'snapshot\n'
    printed = b'print C flat\n' if flat else b'print C\n'
    marker = snapshot + b'DPRINT '
    chunks = data.split(b'[decomp]> ')
    prints = [x[len(printed):] for x in chunks if x.startswith(printed)]
    attempts = [i for i,x in enumerate(chunks) if x.startswith(snapshot)]
    if len(attempts) != len(calls) or len(prints) != len(calls):
        raise RuntimeError((path, len(attempts), len(calls), len(prints), data[-250:]))
    for index in reversed(range(len(attempts))):
        pos = attempts[index]
        if chunks[pos].startswith(marker):
            continue
        key, setup = calls[index]
        if unavailable is None or b'Low-level ERROR:' not in chunks[pos-1]:
            raise RuntimeError((key, chunks[pos-2][:260], chunks[pos-1][:400], chunks[pos][:240]))
        reason = verify_failure(path, setup)
        if reason is None:
            raise RuntimeError((key, 'stock console succeeded where batch failed'))
        print('stock Ghidra produced no C', key, reason, flush=True)
        unavailable[key] = reason
        calls = calls[:index]+calls[index+1:]
        del prints[index]
    snapshots = [x[len(marker):-1] for x in chunks if x.startswith(marker)]
    if len(prints) != len(calls) or len(snapshots) != len(calls):
        raise RuntimeError((path.name, len(calls), len(prints), len(snapshots),
                            [x[:180] for x in chunks if x.startswith(snapshot)
                                                 and not x.startswith(marker)][:5], data[-240:]))
    payload = bytearray()
    for (_, setup), state, c in zip(calls, snapshots, prints):
        if not c.startswith(b'\n') or not c.endswith(b'}\n'):
            raise RuntimeError((path.name, c[:300]))
        payload.extend(b'1 ' if 'option integerformat dec' in setup else b'0 ')
        payload.extend(state)
        payload.extend(b'\n')
    if stages:
        stage_data = re.findall(rb'(?m)^LOOP ([^\n]*)$', data)
        if len(stage_data) != 3:
            raise RuntimeError((path.name, 'missing loop snapshot'))
        payload.extend(b'L'+stage_data[0]+stage_data[1]+b'\n')
    proc = subprocess.run([PRINT], input=payload, capture_output=True, timeout=45)
    lines = proc.stdout.splitlines()
    if proc.returncode or len(lines) != len(calls)+1+int(stages) or not lines[-1].startswith(b'HITS'):
        raise RuntimeError((path.name, [c[0] for c in calls][:2], proc.returncode,
                            proc.stderr[:500], proc.stdout[-200:]))
    rows = [Result(key, expected, bytes.fromhex(got.decode())) for (key, _), expected, got
            in zip(calls, prints, lines)]
    if stages:
        want = list(map(int, stage_data[2].split()))
        actual = bytes.fromhex(lines[-2].decode())
        if actual.startswith(b'ERROR'):
            raise RuntimeError((path.name, actual))
        got = list(map(int, actual.split()))
        def triples(values):
            return sorted(zip(*[iter(values)] * 3, strict=True))
        if len(got) != 3 * want[0] or triples(got) != triples(want[1:]):
            raise AssertionError((path.name, 'loop choices', want, got))
        rows[0].loops = want[0]
        rows[0].recovered = sum(it != 0 for _, it, _ in triples(got))
    return rows, set(map(int, lines[-1].split()[1:]))


def fixture(task):
    path, name, flat = task
    return batch(path, [(path.name + '/' + name, oracle.setup(path, name))], stages=True, flat=flat)


def cause(row):
    if row.actual.startswith(b'ERROR'):
        return row.actual.decode()
    if row.actual.split() == row.expected.split():
        return 'layout'
    pos = next((i for i, (a, b) in enumerate(zip(row.expected, row.actual)) if a != b),
               min(len(row.expected), len(row.actual)))
    if b'/*' in row.expected[max(0, pos-100):pos+5]:
        return 'comment'
    if pos < row.expected.find(b'{'):
        return 'prototype'
    return 'expression or statement'


def report(group, parts, hits, verbose):
    rows = []
    for chunk, seen in parts:
        rows.extend(chunk)
        hits.update(seen)
    bad = compare(rows)
    if len({r.key for r in rows}) != len(rows):
        raise AssertionError('duplicate key')
    problems = Counter(cause(r) for r in rows if r.key in bad)
    print(group, len(rows)-len(bad), '/', len(rows), 'exact', dict(problems), flush=True)
    for r in rows:
        if r.key not in bad:
            continue
        pos = next((i for i, (a, b) in enumerate(zip(r.expected, r.actual)) if a != b),
                   min(len(r.expected), len(r.actual)))
        print(r.key, cause(r), 'byte', pos, repr(r.expected[max(pos-40, 0):pos+75]),
              'got', repr(r.actual[max(pos-40, 0):pos+75]))
        if verbose:
            print(repr(r.expected), repr(r.actual))
    return rows


CROSS = {
    'arm': ('armv7-linux-musleabihf', 'ARM:LE:32:v8:default'),
    'mips': ('mips-linux-musl', 'MIPS:BE:32:default:default'),
    'powerpc': ('powerpc-linux-musl', 'PowerPC:BE:32:default:default'),
}


def segments(image):
    """Map the linked image including stubs, literal pools and zero-fill data."""
    raw = image.read_bytes()
    if raw[:4] == b'\x7fELF':
        if raw[4] != 1:
            raise ValueError('expected a 32-bit ELF')
        endian = '<' if raw[5] == 1 else '>'
        start, = struct.unpack_from(endian + 'I', raw, 28)
        stride, count = struct.unpack_from(endian + 'HH', raw, 42)
        for i in range(count):
            kind, off, address, _, size, mem, flags = struct.unpack_from(endian + '7I', raw, start + i*stride)
            if kind == 1 and mem:
                yield address, raw[off:off+size].ljust(mem, b'\0'), not flags & 2
    else:
        count, = struct.unpack_from('<I', raw, 16)
        at = 32
        for i in range(count):
            command, length = struct.unpack_from('<II', raw, at)
            if command == 0x19:
                address, mem, off, size, _, flags = struct.unpack_from('<4Q2I', raw, at+24)
                if flags and mem:
                    yield address, raw[off:off+size].ljust(mem, b'\0'), not flags & 2
            at += length


def compile_group(folder, arch, opt):
    src = SOURCES / 'cglm-0.9.6/src'
    inputs = sorted(src.rglob('*.c'))
    if not inputs:
        raise FileNotFoundError(src)
    unit = folder / 'math.c'
    unit.write_text(''.join(f'#include "{f}"\n' for f in inputs)
                    + '#define RAYMATH_IMPLEMENTATION\n'
                    + f'#include "{SOURCES}/raylib-5.5/src/raymath.h"\n'
                    + f'#include "{ROOT}/harness/samples/scalar.c"\n')
    image = folder / 'linked'
    # The bare console has no platform import metadata. A stack-check failure
    # stub would fall through into the following linked function.
    common = [CLANG, f'-{opt}', '-std=gnu11', '-Wno-macro-redefined', '-fno-stack-protector']
    if arch in ARCH:
        subprocess.run([*common, '-arch', arch, '-dynamiclib', unit, '-o', image], check=True)
        base, text = macho_text(image)
        language = ARCH[arch]
    else:
        triple, language = CROSS[arch]
        musl = SOURCES.parent / 'ordinary/source/musl-1.2.5'
        bits = folder / 'bits'
        bits.mkdir()
        with (bits / 'alltypes.h').open('wb') as out:
            subprocess.run(['sed', '-f', musl/'tools/mkalltypes.sed', musl/f'arch/{arch}/bits/alltypes.h.in',
                            musl/'include/alltypes.h.in'], stdout=out, check=True)
        includes = [folder, musl/f'arch/{arch}', musl/'arch/generic', musl/'include']
        resource = Path(subprocess.check_output([CLANG, '-print-resource-dir'], text=True).strip())
        obj = folder / 'math.o'
        subprocess.run([*common, '-target', triple, '-fPIC', '-nostdinc', *(f'-I{x}' for x in includes),
                        '-idirafter', resource/'include', '-c', unit, '-o', obj], check=True)
        subprocess.run(['/opt/homebrew/opt/lld/bin/ld.lld', '-shared', obj, '-o', image], check=True)
        desc = subprocess.check_output([LLVM/'llvm-objdump', '-h', image], text=True)
        base = int(re.search(r'(?m)^\s*\d+\s+\.text\s+\w+\s+(\w+)', desc)[1], 16)
        subprocess.run([LLVM/'llvm-objcopy', f'--dump-section=.text={folder}/bytes', image], check=True)
        text = (folder / 'bytes').read_bytes()
    symbols = {}
    for line in subprocess.check_output([LLVM/'llvm-nm', '-n', image], text=True).splitlines():
        m = re.fullmatch(r'([0-9a-fA-F]+) [Tt] (_?[A-Za-z]\w*)', line)
        if not m:
            continue
        addr, name = int(m[1], 16), m[2].removeprefix('_')
        if base <= addr < base+len(text) and not name.startswith(('ltmp', 'Ltmp')):
            symbols.setdefault(addr, name)
    if len(set(symbols.values())) != len(symbols):
        raise AssertionError('duplicate function name')
    xml = folder / 'image.xml'
    xml.write_text(f'<decompilertest><binaryimage arch="{language}">\n'
                   + ''.join(f'<bytechunk space="ram" offset="{addr:#x}" readonly="{str(ro).lower()}">{data.hex()}</bytechunk>\n'
                             for addr, data, ro in segments(image))
                   + ''.join(f'<symbol name="{n}" space="ram" offset="{a:#x}"/>\n' for a, n in symbols.items())
                   + '</binaryimage><script><com>quit</com></script>'
                   + '<stringmatch name="load" min="0" max="1">quit</stringmatch></decompilertest>\n')
    ends = [*list(symbols)[1:], base+len(text)]
    return xml, {name: end - addr for (addr,name),end in zip(symbols.items(), ends, strict=True)}


def compiled(work, group, limit, max_bytes):
    arch, opt = group
    folder = work / f'{arch}-{opt}'
    folder.mkdir()
    xml, symbols = compile_group(folder, arch, opt)
    # Deterministic permutation, independent of the function text and printer results.
    from hashlib import sha256
    eligible = [n for n, size in symbols.items() if not max_bytes or size <= max_bytes]
    names = sorted(eligible, key=lambda name: sha256(f'{arch}/{opt}/{name}'.encode()).digest())
    if len(names) < limit:
        raise AssertionError((group, len(names), limit))
    rows, seen, unavailable = [], set(), {}
    pos = 0
    while len(rows) < limit:
        count = min(40, limit - len(rows))
        calls = [(f'{arch}-{opt}/{name}', [f'lo fu {name}']) for name in names[pos:pos+count]]
        if not calls:
            raise RuntimeError((group, 'exhausted symbols', pos))
        pos += len(calls)
        chunk, hit = batch(xml, calls, unavailable=unavailable)
        rows.extend(chunk)
        seen.update(hit)
    if unavailable:
        print(arch, opt, 'no C from stock judge', dict(Counter(unavailable.values())), flush=True)
    return rows, seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', action='store_true', help='only the fixture set')
    parser.add_argument('--flat', action='store_true', help='compare fixtures against print C flat')
    parser.add_argument('--only', help='filter fixture keys')
    parser.add_argument('--verbose', action='store_true')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--count', type=int, default=500, help='compiled functions per target and optimization')
    parser.add_argument('--max-bytes', type=int, default=0, help='optional maximum linked function span for a bounded run')
    parser.add_argument('--arch', choices=[*ARCH, *CROSS])
    args = parser.parse_args()
    if min(args.jobs, args.count) <= 0 or args.max_bytes < 0:
        parser.error('jobs and count must be positive and max-bytes must be nonnegative')
    if args.max_bytes:
        print('compiled function span limit', args.max_bytes, 'bytes', flush=True)
    start = time.monotonic()
    build()
    tasks = [(p, n, args.flat) for p in sorted(oracle.FIXTURES.glob('*.xml')) for n in functions(ET.parse(p))
             if not args.only or args.only in p.name + '/' + n]
    if not tasks or (not args.only and len(tasks) != 158):
        raise AssertionError(len(tasks))
    hits = set()
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = report('flat fixtures' if args.flat else 'fixtures', pool.map(fixture, tasks), hits, args.verbose)
        print('while loops checked', sum(r.loops for r in rows), 'for recovered', sum(r.recovered for r in rows))
        print('fixture processors', dict(Counter(ET.parse(p).find('binaryimage').get('arch').split(':')[0]
                                                 for p, _, _ in tasks)))
        if len(rows) >= 3:
            self_test(rows)
        if not args.fixtures and not args.only and not args.flat:
            groups = [(a, o) for a in ([args.arch] if args.arch else [*ARCH, *CROSS]) for o in ('O0', 'O2')]
            with tempfile.TemporaryDirectory(dir=WORK) as folder, ThreadPoolExecutor(args.jobs) as workers:
                jobs = {workers.submit(compiled, Path(folder), g, args.count, args.max_bytes): g for g in groups}
                for job in as_completed(jobs):
                    group, part = jobs[job], job.result()
                    rows.extend(report('-'.join(group), [part], hits, args.verbose))
            if len(rows) != len(tasks) + args.count * len(groups):
                raise AssertionError('missing function')
    print('distinct compiled source names', len({r.key.partition('/')[2] for r in rows[len(tasks):]}))
    print('total', len(rows)-len(compare(rows)), '/', len(rows))
    opcodes = {int(code): name for name, code in re.findall(r'CPUI_(\w+)\s*=\s*(\d+)', (CPP/'opcodes.hh').read_text())
               if int(code) < 74}
    print('unreached opcode handlers', [opcodes[i] for i in sorted(opcodes) if i not in hits])
    print('unreached branches', [name for i, name in NAMES.items() if i not in hits])
    print('elapsed %.2fs' % (time.monotonic() - start))
    return int(bool(compare(rows)))


if __name__ == '__main__':
    sys.exit(main())
