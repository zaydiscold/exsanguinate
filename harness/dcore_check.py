"""Compare Funcdata::printRaw from funcdata.cc before and after the first heritage and deadcode actions.

python3 -I harness/lane.py dcore run dcore.main build/lanes/dcore/dump
python3 -I harness/dcore_check.py [--stage raw|heritage|deadcode|all] [--exercise] [FIXTURE.xml ...]
"""
import argparse
from collections import Counter
from functools import lru_cache
from itertools import zip_longest
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle
from slot import slot

BINARY = oracle.ROOT / 'build/lanes/dcore/dump'
STOPS = {'raw': 'mainloop:heritage', 'heritage': 'mainloop:paramdouble', 'deadcode': 'mainloop:dynamicmapping'}


class Unsupported(Exception):
    pass


def functions(tree):
    current, seen = None, set()
    for node in tree.iter('com'):
        w = (node.text or '').split()
        if len(w) == 4 and w[:2] in (['map', 'fun'], ['map', 'function']):
            current = w[3]
        if w and w[0] in ('lo', 'load') and len(w) == 3 and w[1] in ('fu', 'function'):
            current = w[2]
        if len(w) == 1 and w[0].startswith('dec') and current not in seen:
            seen.add(current)
            yield current


def compare(expected, actual):
    for n, (a, b) in enumerate(zip_longest(expected, actual), 1):
        if a != b:
            return f'line {n} expected {a!r} got {b!r}'
    return None


def self_check():
    text = ['0', 'Basic Block 0', 'pc:1:\tx = y']
    for corrupt, line in ((text[1:], 1), (text[:1] + ['bad'] + text[2:], 2),
                          (text[:-1] + [text[-1].replace(':1:', ':2:')], 3),
                          (text[:-1], 3), (text + [''], 4)):
        assert compare(text, corrupt).startswith(f'line {line} ')
    assert compare(text, text) is None


def judge(path, name, stages):
    commands = []
    for i, stage in enumerate(stages):
        commands.extend([f'break start {STOPS[stage]}', 'continue' if i else 'decompile', 'print raw'])
    with slot('ghidra'):
        parts = oracle.run(path, name, commands)
    data = {}
    pos = next((i for i, (key, _) in enumerate(parts) if key == commands[0]), len(parts))
    for stage in stages:
        group = parts[pos:pos + 3]
        stop = STOPS[stage]
        if len(group) != 3 or group[-1][0] != 'print raw' or not any(
                re.search(rf'^Break at (?:.*:)?{stop} start$', s) for s in group[1][1]):
            reason = ' '.join(line for _, lines in group[:2] for line in lines)
            data[stage] = Unsupported(f'judge did not stop at {stop} {reason[:150]}')
        else:
            data[stage] = group[2][1]
        pos += 3
    return data


@lru_cache(None)
def languages():
    rows = {}
    for file in sorted((Path(oracle.HOME) / 'Ghidra/Processors').glob('*/data/languages/*.ldefs')):
        for lang in ET.parse(file).iter('language'):
            rows[lang.get('id')] = file.parent, lang
    return rows


@lru_cache(None)
def specs(arch):
    key, compiler = arch.rsplit(':', 1)
    if key not in languages():
        raise Unsupported(f'no installed language {key}')
    directory, lang = languages()[key]
    choices = list(lang.iter('compiler'))
    cs = next((c for c in choices if c.get('id') == compiler), None)
    prefixed = [c for c in choices if c.get('id').startswith(compiler)]
    if cs is None and len(prefixed) == 1:
        cs = prefixed[0]
    if cs is None and compiler == 'default':
        cs = choices[0]
    if cs is None:
        raise Unsupported(f'compiler spec {compiler}')
    return (directory / lang.get('slafile'), ET.parse(directory / lang.get('processorspec')),
            ET.parse(directory / cs.get('spec')), int(lang.get('size')) // 8)


def number(text):
    return int(text, 0)


def type_info(decl, ptr, records):
    typ = decl.strip().split()[0]
    if '*' in decl:
        return ptr, 'general', False
    if typ in records:
        return records[typ], 'general', False
    if typ in ('bool', 'char', 'byte'):
        return 1, 'general', False
    if typ == 'void':
        return 0, 'general', False
    m = re.fullmatch(r'(u?int|float)(\d+)', typ)
    if not m:
        return 0, 'unknown', False
    return int(m[2]), 'float' if m[1] == 'float' else 'general', m[1] == 'int'


def records_and_declarations(commands, ptr):
    records, declarations = {}, {}
    for cmd in commands:
        if cmd.startswith('pointer setting '):
            records[cmd.split()[2]] = ptr
        if not cmd.startswith('parse line '):
            continue
        decl = cmd[11:]
        m = re.search(r'(?:struct|union)\s+(\w+)\s*\{(.*)\}', decl)
        if m:
            end, align = 0, 1
            for field in m[2].split(';'):
                if not field.strip():
                    continue
                width, _, _ = type_info(field, ptr, records)
                count = re.search(r'\[(\d+)\]', field)
                boundary = max(1, min(ptr, width))
                align = max(align, boundary)
                size = width * (int(count[1]) if count else 1)
                if decl.startswith('union '):
                    end = max(end, size)
                else:
                    end = (end + boundary - 1) // boundary * boundary + size
            records[m[1]] = (end + align - 1) // align * align
        fn = re.match(r'extern\s+(.+?)\b([\w:]+)\s*\((.*)\)\s*;', decl)
        if fn:
            declarations[fn[2]] = fn[1], fn[3]
    return records, declarations


def descriptors(proto, decl, ptr, records):
    if proto is None or decl is None:
        return
    if '...' in decl[1]:
        yield 'varargs'
    result_width = type_info(decl[0], ptr, records)[0]
    hidden = proto.find("./input/pentry[@storage='hiddenret']/register")
    if hidden is not None and result_width > 2 * ptr:
        yield f"arg:{hidden.get('name')}:{ptr}:0:0"
    for side, values in [('output', [decl[0]]), ('input', decl[1].split(','))]:
        used = set()
        groups = {child: group for group in proto.findall(f'./{side}/group') for child in group.findall('pentry')}
        stack = 0
        for val in values:
            if not val.strip() or val.strip() == '...':
                continue
            width, kind, signed = type_info(val, ptr, records)
            if width == 0:
                continue
            for p in proto.findall(f'./{side}//pentry'):
                j = groups.get(p, p)
                if p.get('storage') == 'hiddenret':
                    continue
                if j in used or not int(p.get('minsize')) <= width <= int(p.get('maxsize')):
                    continue
                if p.get('metatype', p.get('storage')) == 'float' and kind != 'float':
                    continue
                reg, addr = p.find('register'), p.find('addr')
                label = 'arg' if side == 'input' else 'result'
                if reg is not None:
                    used.add(j)
                    ext = {'zero': 17, 'sign': 18, 'inttype': 18 if signed else 17}.get(p.get('extension'), 0)
                    yield f"{label}:{reg.get('name')}:{width}:{ext}:0"
                    break
                if addr is not None and addr.get('space') == 'join' and side == 'output':
                    parts = [addr.get(f'piece{i}') for i in range(1, len(addr.attrib)) if f'piece{i}' in addr.attrib]
                    yield 'join:' + ':'.join(parts)
                    break
                if addr is not None and addr.get('space') == 'stack':
                    align = int(p.get('align', ptr))
                    offset = number(addr.get('offset', '0')) + stack
                    stack += (width + align - 1) // align * align
                    yield f'{label}:stack:{width}:0:{offset}'
                    break


def prepare(path, name, tree, code_path):
    image = tree.find('.//binaryimage')
    sla, pspec, cspec, ptr = specs(image.get('arch'))
    commands = oracle.setup(path, name)
    symbols = {s.get('name'): number(s.get('offset')) for s in image.iter('symbol')}
    extra, noreturn = [], set()
    for cmd in commands:
        w = cmd.split()
        if len(w) >= 4 and w[:2] in (['map', 'fun'], ['map', 'function']):
            symbols[w[3]] = number(w[2].lstrip('r'))
        elif w[:2] == ['override', 'flow'] and w[-1] == 'callreturn':
            extra.append(f'tail:{number(w[2].lstrip("r"))}')
        elif w[:2] == ['option', 'noreturn']:
            noreturn.add(w[2])
    if name not in symbols:
        raise Unsupported('no entry address')
    entry = symbols[name]
    code = [(number(c.get('offset')), bytes.fromhex(c.text)) for c in image.iter('bytechunk')]
    selected = [(a, b) for a, b in code if abs(a - entry) < (1 << 20) or a <= entry < a + len(b)]
    if not selected:
        raise Unsupported('no byte chunk at entry')
    base = min(a for a, _ in selected)
    blob = bytearray(max(a + len(b) for a, b in selected) - base)
    for a, b in selected:
        blob[a - base:a - base + len(b)] = b
    code_path.write_bytes(blob)
    context, tracks = [], []
    for spec in (pspec, cspec):
        for group in spec.findall('./context_data/*'):
            lo, hi = number(group.get('first', '0')), number(group.get('last', '0xffffffffffffffff'))
            for item in group.findall('set'):
                key, value = item.get('name'), number(item.get('val'))
                if group.tag == 'context_set':
                    region = f':{lo}:{hi}' if 'first' in group.attrib or 'last' in group.attrib else ''
                    context.append(f'context:{key}:{value & 0xffffffff}{region}')
                elif group.tag == 'tracked_set' and lo <= entry <= hi:
                    tracks.append(f'track:{key}:{value & 0xffffffffffffffff}')
    for cmd in commands:
        w = cmd.split()
        if w[:2] in (['set', 'track'], ['set', 'context']):
            lo, hi = (number(re.search(r'0x[\da-fA-F]+', word)[0]) for word in w[4:6])
            if w[1] == 'context':
                context.append(f'context:{w[2]}:{number(w[3])}:{lo}:{hi}')
            elif lo <= entry <= hi:
                tracks.append(f'track:{w[2]}:{number(w[3])}')
    for delay in cspec.findall('./deadcodedelay'):
        extra.append(f"dead_delay:{delay.get('space')}:{number(delay.get('delay'))}")
    ra = cspec.find('./returnaddress/register')
    if ra is not None:
        extra.append(f"ra:{ra.get('name')}")
    sp = cspec.find('./stackpointer')
    proto = cspec.find('./default_proto/prototype')
    if sp is not None and proto is not None:
        pop = proto.get('extrapop', '0')
        pop = 0xffffffff if pop == 'unknown' else number(pop) & 0xffffffff
        extra.append(f"sp:{sp.get('register')}:{pop}")
    if proto is not None:
        output = proto.find('output')
        if output is not None and (output.get('killedbycall') == 'true' or output.find('rule') is None):
            extra.append('kill_outputs')
        for join in proto.findall("./output/pentry/addr[@space='join']"):
            for key, value in join.attrib.items():
                if key.startswith('piece') and ':' not in value:
                    extra.append(f'effect:output:{value}:1:0:1')
        seen = set()
        for entry_spec in proto.findall('./output//pentry'):
            reg = entry_spec.find('register')
            if reg is None:
                continue
            cls = int(entry_spec.get('storage', entry_spec.get('metatype')) == 'float')
            secondary = int(cls in seen and output.find('rule') is not None)
            seen.add(cls)
            extra.append(f"effect:output:{reg.get('name')}:{entry_spec.get('minsize',1)}:{cls}:{secondary}")
        for kind in ('input', 'unaffected', 'killedbycall', 'returnaddress'):
            for reg in proto.findall(f'./{kind}//register'):
                extra.append(f"effect:{kind}:{reg.get('name')}")
    records, decls = records_and_declarations(commands, ptr)
    if 'option readonly on' in commands:
        for c in image.iter('bytechunk'):
            if c.get('readonly') == 'true':
                a = number(c.get('offset'))
                extra.append(f'readonly:{a}:{a + len(bytes.fromhex(c.text))}')
    for reg in cspec.findall("./prefersplit[@style='inhalf']/register"):
        extra.append(f"prefersplit:{reg.get('name')}")
    for fix in cspec.findall('./callotherfixup'):
        copy = re.fullmatch(r'\s*(\w+)\s*=\s*\1\s*;\s*', fix.findtext('pcode/body', ''))
        if copy:
            extra.append(f"copyfix:{fix.get('targetop')}:{copy[1]}")
    for cmd in commands:
        w = cmd.split()
        if w[:2] == ['fixup', 'apply']:
            body = cspec.findtext(f"./callfixup[@name='{w[2]}']/pcode/body", '')
            call = re.fullmatch(r'\s*call\s*\[(\w+)\]\s*;\s*', body)
            if call:
                extra.append(f'callfix:{symbols[w[3]]}:{call[1]}')
        if w[:2] == ['override', 'proto']:
            site = number(w[2].lstrip('r'))
            decl = re.search(r'\s(\w+)\s+\w+\((.*)\)', cmd)
            if decl:
                extra.append(f'site:{site}::1:0')
                extra.extend(descriptors(proto, (decl[1], decl[2]), ptr, records))
    for key, addr in symbols.items():
        extra.append(f'symbol:{addr}:{key.split(chr(58))[-1]}:{int(key in decls)}:{int(key in noreturn)}')
        if f'option inline {key}' in commands:
            extra.append('inline')
        extra.extend(descriptors(proto, decls.get(key), ptr, records))
    return [str(sla), str(code_path), str(base), str(entry), *context, *tracks, *extra]


def check(path, name, tree, stages, show, exercise=False):
    try:
        expected = judge(path, name, stages)
    except (SystemExit, subprocess.TimeoutExpired) as exc:
        return {stage: ('unsupported', f'judge {exc}') for stage in stages}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            args = prepare(path, name, tree, Path(tmp) / 'bytes')
            args.insert(4, 'exercise' if exercise else stages[-1])
            result = subprocess.run([BINARY, *args], text=True, capture_output=True, timeout=15)
        if result.returncode:
            message = result.stderr.strip()[:250] or f'exit {result.returncode}'
            raise Unsupported(message)
        actual = {}
        key = 'raw'
        actual[key] = []
        for line in result.stdout.splitlines():
            if line in ('===heritage===', '===deadcode==='):
                key = line.strip('=')
                actual[key] = []
            else:
                actual[key].append(line)
    except (Unsupported, SystemExit, OSError, ET.ParseError, subprocess.TimeoutExpired) as exc:
        actual = {stage: Unsupported(str(exc)) for stage in stages}
    results = {}
    for stage in stages:
        ref, got = expected[stage], actual.get(stage, Unsupported(f'{stage} not implemented'))
        if isinstance(ref, Unsupported) or isinstance(got, Unsupported):
            results[stage] = 'unsupported', str(ref if isinstance(ref, Unsupported) else got)
            continue
        if show:
            print('\n'.join(got))
        diff = compare(ref, got)
        if exercise and not diff:
            op = next(i for i, line in enumerate(got) if re.search(r':[0-9a-f]+:\t', line))
            changed = got.copy()
            changed[op] = re.sub(r':([0-9a-f]+):\t', lambda m: f':{int(m[1],16)+1:x}:\t', changed[op], count=1)
            for bad, line in [(changed, op + 1), (got[:-1], len(got)), (got + [''], len(got) + 1)]:
                if not (compare(ref, bad) or '').startswith(f'line {line} '):
                    raise AssertionError(f'{path.name} {name} {stage} missed corruption at {line}')
        results[stage] = ('different', diff) if diff else ('exact', '')
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', nargs='*')
    parser.add_argument('--stage', choices=['all', *STOPS], default='raw')
    parser.add_argument('--function')
    parser.add_argument('--show', action='store_true')
    parser.add_argument('--quiet', action='store_true')
    parser.add_argument('--exercise', action='store_true',
                        help='Check arena links at every stop and run two more mask and heritage passes.')
    args = parser.parse_args()
    self_check()
    stages = list(STOPS) if args.stage == 'all' else [args.stage]
    paths = [oracle.FIXTURES / p for p in args.fixtures] or sorted(oracle.FIXTURES.glob('*.xml'))
    counts = {stage: Counter() for stage in stages}
    for path in paths:
        tree = ET.parse(path)
        for name in functions(tree):
            if args.function and name != args.function:
                continue
            results = check(path, name, tree, stages, args.show, args.exercise)
            for stage, (kind, detail) in results.items():
                counts[stage][kind] += 1
                if kind != 'exact' or not args.quiet:
                    print(stage, path.name, name, kind, detail, flush=True)
    for stage, tally in counts.items():
        print(f"{stage} {len(paths)} fixtures {sum(tally.values())} functions "
              f"{tally['exact']} exact {tally['different']} different {tally['unsupported']} unsupported")
    if args.exercise:
        print(f"exercise {sum(t['exact'] for t in counts.values()) * 3} deliberate dump changes detected")
    return int(any(not c or c['different'] or c['unsupported'] for c in counts.values()))


if __name__ == '__main__':
    sys.exit(main())
