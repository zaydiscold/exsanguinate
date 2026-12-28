"""Compare architecture.cc settings and the arguments used to initialize Funcdata."""
import argparse
from collections import Counter, defaultdict
from itertools import zip_longest
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dcore_check as reference
from dproto_check import enumerate_selections
import oracle
from slot import slot

ROOT = oracle.ROOT
BUILD = ROOT / 'build/lanes/dspec'
BINARY = BUILD / 'check'
JUDGE = BUILD / 'judge'


def space_check():
    if shutil.disk_usage(ROOT).free < 12 * 1024**3:
        raise SystemExit('Under 12 GiB free')


def run(*args):
    space_check()
    with slot('ghidra'):
        result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f'{args[:3]} exited {result.returncode}: {result.stderr[:500]}')
    return result.stdout.splitlines()


def type_name(field):
    return '*' if '*' in field else field.strip().split()[0]


def declaration(result, params):
    return ':'.join(['decl', type_name(result), *(type_name(p) for p in params.split(',') if p.strip())])


def extras(path, name):
    """Script-specific overrides consumed outside the raw driver."""
    current = None
    for cmd in ET.parse(path).iter('com'):
        words = (cmd.text or '').split()
        if not words:
            continue
        if words[0] in ('lo', 'load') and len(words) == 3 and words[1] in ('fu', 'function'):
            current = words[2]
        if words[:2] in (['map', 'fun'], ['map', 'function']) and len(words) == 4:
            current = words[3]
        if len(words) == 1 and words[0].startswith('dec') and current == name:
            break
        if words[:2] == ['map', 'return'] and words[2].startswith('s') and current:
            width = reference.type_info(words[3], 0, {})[0]
            yield f'stackret:{current}:{int(words[2][1:], 0)}:{width}'
        if words[0] == 'volatile':
            space, start, size = ''.join(words[1:]).strip('[]').split(',')
            yield f'volatile:{space}:{int(start, 0)}:{int(size, 0)}'


def inputs(path, name, tree, code_path, *, aligned=False):
    """Extract only image bytes, symbols and script commands. No processor or ABI lookup."""
    image = tree.find('.//binaryimage')
    commands = oracle.setup(path, name)
    symbols = {s.get('name'): int(s.get('offset'), 0) for s in image.iter('symbol')}
    noreturn, decls = set(), {}
    ops = ['aligned'] if aligned else []
    for cmd in commands:
        w = cmd.split()
        if len(w) >= 4 and w[:2] in (['map', 'fun'], ['map', 'function']):
            symbols[w[3]] = int(w[2].lstrip('r'), 0)
        elif w[:2] == ['override', 'flow'] and w[-1] == 'callreturn':
            ops.append(f'tail:{int(w[2].lstrip("r"), 0)}')
        elif w[:2] == ['option', 'noreturn']:
            noreturn.add(w[2])
        elif w[:2] == ['parse', 'line']:
            line = cmd[11:]
            rec = re.search(r'(struct|union)\s+(\w+)\s*\{(.*)\}', line)
            if rec:
                fields = ['record', rec[2], rec[1]]
                for field in rec[3].split(';'):
                    if field.strip():
                        count = re.search(r'\[(\d+)\]', field)
                        fields.append(f'{type_name(field)},{count[1] if count else 1}')
                ops.append(':'.join(fields))
            fn = re.match(r'extern\s+(.+?)\b([\w:]+)\s*\((.*)\)\s*;', line)
            if fn:
                decls[fn[2]] = declaration(fn[1], fn[3])
    # A named relative pointer has the storage of any other pointer.
    relative = {w[2] for w in map(str.split, commands) if w[:2] == ['pointer', 'setting']}
    decls = {k: ':'.join('*' if part in relative else part for part in v.split(':')) for k, v in decls.items()}
    entry = symbols[name]
    chunks = [(int(c.get('offset'), 0), bytes.fromhex(c.text), c.get('readonly') == 'true')
              for c in image.iter('bytechunk')]
    selected = [(a, b) for a, b, _ in chunks if abs(a - entry) < 1 << 20 or a <= entry < a + len(b)]
    base = min(a for a, _ in selected)
    blob = bytearray(max(a + len(b) for a, b in selected) - base)
    for a, b in selected:
        blob[a - base:a - base + len(b)] = b
    code_path.write_bytes(blob)
    if 'option readonly on' in commands:
        ops.extend(f'readonly:{a}:{a + len(b)}' for a, b, ro in chunks if ro)
    for cmd in commands:
        w = cmd.split()
        if w[:2] in (['set', 'context'], ['set', 'track']):
            lo, hi = (int(re.search(r'0x[\da-fA-F]+', word)[0], 0) for word in w[4:6])
            if w[1] == 'context':
                ops.append(f'context:{w[2]}:{int(w[3], 0)}:{lo}:{hi}')
            elif lo <= entry <= hi:
                ops.append(f'track:{w[2]}:{int(w[3], 0)}')
        if w[:2] == ['fixup', 'apply']:
            ops.append(f'apply:{w[2]}:{symbols[w[3]]}')
        if w[:2] == ['override', 'proto']:
            decl = re.search(r'\s(\w+)\s+\w+\((.*)\)', cmd)
            if decl:
                ops.extend([f'site:{int(w[2].lstrip("r"), 0)}:@{int(w[2].lstrip("r"), 0)}:1:0', declaration(decl[1], decl[2])])
    for key, addr in symbols.items():
        ops.append(f"symbol:{addr}:{key.split(':')[-1]}:{int(key in decls)}:{int(key in noreturn)}")
        if f'option inline {key}' in commands:
            ops.append('inline')
        if key in decls:
            ops.append(decls[key])
    return [str(code_path), str(base), str(entry), 'raw', *ops]


def fixtures(scratch):
    groups = defaultdict(list)
    for path in sorted(oracle.FIXTURES.glob('*.xml')):
        tree = ET.parse(path)
        target = tree.find('.//binaryimage').get('arch')
        for name in reference.functions(tree):
            code = scratch / f'{path.stem}-{len(groups[target])}.bin'
            args = inputs(path, name, tree, code)
            original = code.read_bytes()
            expected = reference.prepare(path, name, tree, code)
            assert original == code.read_bytes()
            expected.insert(4, 'raw')
            groups[target].append((name, args, expected))
    passed = total = 0
    for target, cases in groups.items():
        manifest = scratch / 'cases'
        manifest.write_text(''.join('\t'.join(args) + '\n' for _, args, _ in cases))
        lines = run(BINARY, 'cases', Path(oracle.HOME) / 'Ghidra/Processors', target, manifest)
        assert len(lines) == len(cases)
        for (name, _, expected), line in zip(cases, lines):
            total += 1
            diff = reference.compare(expected, line.split('\t'))
            if diff:
                print(target, name, diff)
            else:
                passed += 1
    print(f'Fixture settings {passed}/{total}', flush=True)
    return passed == total and total > 0


def build():
    space_check()
    BUILD.mkdir(parents=True, exist_ok=True)
    cpp = Path(oracle.GHIDRA) / 'Ghidra/Features/Decompiler/src/decompile/cpp'
    objects = sorted(p for p in (ROOT / 'build/oracle/obj').glob('*.o') if p.name != 'consolemain.o')
    if not objects:
        raise SystemExit('Missing oracle objects. Run harness/oracle_build.sh first.')
    with slot('ghidra'):
        subprocess.run([os.environ.get('CXX', 'clang++'), '-std=c++11', '-O2', '-D__TERMINAL__',
                        '-DOPACTION_DEBUG', f'-I{cpp}', ROOT / 'harness/dspec_judge.cc',
                        *objects, '-lz', '-o', JUDGE], check=True)
    subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dspec', 'run', 'dspec.main', BINARY],
                   cwd=ROOT, check=True)


def normalize(rows):
    """Compare effective property intervals, regardless of redundant partition points."""
    result = Counter()
    changes = defaultdict(list)
    highest = {}
    for row in rows:
        fields = row.split()
        kind = fields[0]
        if kind == 'space':
            highest[fields[1]] = int(fields[4])
        if kind == 'property':
            _, space, at, bits = fields
            for key, bit in zip(('volatile', 'readonly', 'incidental'), bits):
                changes[key, space].append((int(at), int(bit)))
        elif kind in ('volatile', 'readonly', 'incidental'):
            _, space, lo, hi = fields
            changes[kind, space].append((int(lo), int(hi), True))
        else:
            result[row] += 1
    for (key, space), values in changes.items():
        if len(values[0]) == 2:
            transitions = sorted(values)
        else:
            points = sorted({x for lo, hi, _ in values for x in (lo, hi + 1)})
            transitions = [(x, next((v for lo, hi, v in reversed(values) if lo <= x <= hi), False))
                           for x in points]
        previous = 0
        for at, active in transitions:
            if active != previous and at <= highest.get(space, 2**64 - 1):
                result[f'{key} {space} {at} {int(active)}'] += 1
            previous = active
    return result


def compare(expected, actual):
    a, b = normalize(expected), normalize(actual)
    return a - b, b - a


def pairs(scratch, pattern):
    home = Path(oracle.GHIDRA)
    root = home / 'Ghidra/Processors'
    selections = list(enumerate_selections(home))
    catalog = run(BINARY, 'catalog', root)
    files = {key: tuple(map(Path, paths)) for key, _, *paths in (row.split('\t') for row in catalog)}
    assert len(files) == len(catalog) == len(selections)
    for s in selections:
        assert files[s.target] == (s.sla, s.pspec, s.cspec), (s.target, files[s.target], s)
    targets = [s.target for s in selections if re.search(pattern, s.target)]
    assert targets
    raw = scratch / 'empty.bin'
    raw.write_bytes(bytes(64))
    actual = {}
    for line in run(BINARY, 'pairs', root, *targets):
        if line.startswith('PAIR '):
            target = line[5:]
            actual[target] = []
        else:
            actual[target].append(line)
    assert list(actual) == targets
    passed = rejected = rows = 0
    failures = Counter()
    for target in targets:
        expected = run(JUDGE, home, target, raw)
        assert expected and actual[target]
        missing, extra = compare(expected, actual[target])
        if missing or extra:
            failures.update(set(r.split()[0] for r in missing + extra))
            print(target, 'missing', [r[:200] for r in list(missing)[:2]],
                  'extra', [r[:200] for r in list(extra)[:2]], flush=True)
        elif expected[0].startswith('ERR '):
            rejected += 1
            print(target, 'matching rejection', expected[0])
        else:
            passed += 1
            rows += len(expected)
    print(f'{len(catalog)} selections resolved. Architecture settings {passed}/{len(targets)} loaded and equal, '
          f'{rejected} matching rejections, {len(targets) - passed - rejected} different. '
          f'{rows} reference rows. {dict(failures)}', flush=True)
    return passed + rejected == len(targets)


def planted(scratch):
    """Exercise tags absent from the distribution and change real input values independently."""
    target = 'x86:LE:64:default:gcc'
    selection = next(x for x in enumerate_selections(Path(oracle.GHIDRA)) if x.target == target)
    home = scratch / 'sample'
    root = home / 'Ghidra/Processors'
    directory = root / 'sample/data/languages'
    directory.mkdir(parents=True)
    (directory / selection.sla.name).symlink_to(selection.sla)
    ps = directory / selection.pspec.name
    cs = directory / selection.cspec.name
    ld = directory / 'sample.ldefs'
    original = next(p for p in selection.sla.parent.glob('*.ldefs')
                    if any(n.get('id') == target.rsplit(':', 1)[0] for n in ET.parse(p).iter('language')))
    shutil.copyfile(original, ld)
    shutil.copyfile(selection.pspec, ps)
    raw = scratch / 'planted.bin'
    raw.write_bytes(bytes(64))
    doc = ET.parse(selection.cspec)
    compiler = doc.getroot()
    ET.SubElement(compiler, 'deadcodedelay', space='ram', delay='3')
    ET.SubElement(compiler, 'funcptr', align='12')
    ET.SubElement(compiler, 'aggressivetrim', signext='true')
    ET.SubElement(compiler, 'enum', size='2', signed='true')
    ET.SubElement(ET.SubElement(compiler, 'readonly'), 'range', space='ram', first='0x123', last='0x155')
    ET.SubElement(ET.SubElement(compiler, 'inferptrbounds'), 'range', space='ram', first='128', last='1024')
    ET.SubElement(compiler, 'eval_called_prototype', name=doc.find('./default_proto/prototype').get('name'))
    doc.write(cs)
    expected = run(JUDGE, home, target, raw)

    def read():
        lines = run(BINARY, 'pairs', root, target)
        assert lines[0] == f'PAIR {target}'
        return lines[1:]

    assert expected[0].startswith('arch '), expected[:2]
    missing, extra = compare(expected, read())
    assert not missing and not extra, (missing, extra)
    for path, attr, value, kinds in [
            ('./funcptr', 'align', '8', ['arch']),
            ('./deadcodedelay', 'delay', '7', ['space']),
            ('./inferptrbounds/range', 'last', '1025', ['space']),
            ('./readonly/range', 'first', '0x121', ['readonly']),
            ('./data_organization/wchar_size', 'value', '2', ['layout']),
            ('./default_proto/prototype', 'extrapop', '12', ['proto', 'proto']),
            ('./aggressivetrim', 'signext', 'false', ['arch'])]:
        node = doc.find(path)
        old = node.get(attr)
        node.set(attr, value)
        doc.write(cs)
        missing, extra = compare(expected, read())
        for delta in missing, extra:
            assert sorted(r.split()[0] for r in delta.elements()) == kinds, (path, missing, extra)
        node.set(attr, old)
    doc.write(cs)
    for file, parent in ((ps, '.'), (cs, './default_proto/prototype/input'), (cs, './data_organization')):
        original_bytes = file.read_bytes()
        corrupted = ET.parse(file)
        ET.SubElement(corrupted.find(parent), 'unknown_test_element')
        corrupted.write(file)
        assert read() == [f'ERR Unknown element <unknown_test_element> in <{corrupted.find(parent).tag}>']
        file.write_bytes(original_bytes)
    malformed = ET.parse(ld)
    ET.SubElement(malformed.find('language'), 'unknown_language_element')
    malformed.write(ld)
    try:
        read()
    except RuntimeError as exc:
        assert 'Unknown element <unknown_language_element> in <language>' in str(exc)
    else:
        raise AssertionError('unknown language element went unreported')
    print('Planted changes detected at the expected settings 7/7. Unknown elements named 4/4.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--skip-build', action='store_true')
    parser.add_argument('--stage', choices=['all', 'fixtures', 'pairs', 'planted'], default='all')
    parser.add_argument('--filter', default='.', help='Regular expression for installed language/compiler pairs')
    args = parser.parse_args()
    if not args.skip_build:
        build()
    ok = True
    with TemporaryDirectory(prefix='dspec-') as tmp:
        scratch = Path(tmp)
        if args.stage in ('all', 'fixtures'):
            ok &= fixtures(scratch)
        if args.stage in ('all', 'pairs'):
            ok &= pairs(scratch, args.filter)
        if args.stage in ('all', 'planted'):
            planted(scratch)
    return int(not ok)


if __name__ == '__main__':
    sys.exit(main())
