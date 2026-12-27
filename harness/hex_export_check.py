"""Verify native HEX exports with an independent decoder and both installed Ghidra loaders."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


HARNESS = Path(__file__).resolve().parent
S_WIDTH = {'0': 2, '1': 2, '2': 3, '3': 4, '5': 2, '6': 3, '7': 4, '8': 3, '9': 2}


def intel_record(kind, address, data=b''):
    body = bytes([len(data)]) + address.to_bytes(2, 'big') + bytes([kind]) + data
    return b':' + (body + bytes([-sum(body) & 255])).hex().encode() + b'\n'


def flatten(rows):
    merged = []
    for address, data in sorted(rows):
        if merged:
            start, prior = merged[-1]
            assert start + len(prior) <= address
            if start + len(prior) == address:
                prior.extend(data)
                continue
        merged.append((address, bytearray(data)))
    return [(address, bytes(data)) for address, data in merged]


def examine_intel(raw):
    base, start, eof = 0, None, False
    rows = []
    for line in raw.splitlines():
        assert line.startswith(b':') and not eof, line
        body = bytes.fromhex(line[1:].decode('ascii'))
        data = body[4:-1]
        assert len(data) == body[0] and sum(body) % 256 == 0, line
        offset, kind = int.from_bytes(body[1:3], 'big'), body[3]
        if kind == 0:
            assert data and offset + len(data) <= 0x10000, line
            rows.append((base + offset, data))
        else:
            assert offset == 0, line
            if kind == 4:
                assert len(data) == 2, line
                base = int.from_bytes(data, 'big') << 16
            elif kind == 5:
                assert len(data) == 4 and start is None, line
                start = int.from_bytes(data, 'big')
            else:
                assert kind == 1 and not data, line
                eof = True
    assert eof
    return flatten(rows), start


def examine_srec(raw, width, count_kind=None):
    rows, start, count_seen = [], None, False
    lines = raw.decode('ascii').splitlines()
    assert lines[0] == 'S0030000FC'
    for i, line in enumerate(lines):
        assert line.startswith('S')
        kind = line[1]
        n = S_WIDTH[kind]
        body = bytes.fromhex(line[2:])
        assert body[0] == len(body) - 1 and sum(body) % 256 == 255, line
        address = int.from_bytes(body[1:1 + n], 'big')
        data = body[1 + n:-1]
        if kind in '123':
            assert int(kind) == width - 1 and 0 < len(data) <= 16 and not count_seen, line
            rows.append((address, data))
        elif kind in '56':
            assert not count_seen and not data and address == len(rows), line
            assert kind == (count_kind or '5'), line
            count_seen = True
        elif kind in '789':
            assert count_seen and i == len(lines) - 1 and not data and n == width, line
            start = address
        else:
            assert kind == '0' and i == 0, line
    assert count_seen
    return flatten(rows), start


def native_import(binary, source, side):
    project = json.loads(subprocess.check_output([binary, 'import-hex', source, side]))
    data = side.read_bytes()
    assert project['sidecar_sha256'] == hashlib.sha256(data).hexdigest()
    return project, data


def mapped(project, side):
    rows = []
    for r in project['regions']:
        for chunk in r.get('contents', []):
            start = chunk['file_offset']
            rows.append((int(r['address'], 16) + chunk['relative'],
                         side[start:start + chunk['length']]))
    return flatten(rows)


def part(relative, file_offset, length):
    return dict(relative=relative, file_offset=file_offset, length=length)


def region(address, size, *parts):
    return dict(name=f'ram_{address:x}', address=hex(address), size=size, contents=list(parts))


def project(regions, side, entry):
    start = None if entry is None else hex(entry)
    return dict(bloodwork_project=1, name='Synthetic export', functions=[],
                entry=start, entry_points=[] if start is None else [start],
                regions=regions, sidecar_sha256=hashlib.sha256(side).hexdigest())


def export(binary, name, work, obj, data, fmt, rows, entry, width=2, count_kind=None):
    path, side = work / (name + '.json'), work / (name + '.bytes')
    path.write_text(json.dumps(obj), encoding='utf-8')
    side.write_bytes(data)
    raw = subprocess.check_output([binary, 'export-hex', path, side, fmt])
    assert raw.endswith(b'\n') and raw == raw.upper()
    if fmt == 'intel':
        assert examine_intel(raw) == (rows, entry)
        assert max(len(line) for line in raw.splitlines()) <= 43
    else:
        assert examine_srec(raw, width, count_kind) == (rows, entry)
    source = work / f'{name}.{fmt}'
    source.write_bytes(raw)
    reimport, packed = native_import(binary, source, source.with_suffix(source.suffix + '.roundtrip.bytes'))
    assert mapped(reimport, packed) == rows
    assert packed == b''.join(data for _, data in rows)
    assert reimport['entry'] == (None if entry is None else hex(entry))
    assert reimport['entry_points'] == ([] if entry is None else [hex(entry)])
    return source


def ghidra(work, source, loader, rows, entry):
    cmd = [sys.executable, HARNESS / 'slot.py', 'ghidra', '--', 'analyzeHeadless',
           work, 'HexExport', '-import', source, '-loader', loader,
           '-processor', 'x86:LE:32:default', '-noanalysis', '-scriptPath',
           HARNESS / 'hex_export', '-postScript', 'HexExportRows.java']
    reference = work / 'ghidra-reference.hex'
    if loader == 'IntelHexLoader':
        cmd.append(reference)
    cmd.append('-deleteProject')
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, timeout=210)
    actual = flatten((int(a), bytes.fromhex(b)) for a, b in
                     re.findall(r'HEXROW (\d+) ([0-9a-f]+)', run.stdout))
    starts = [int(address) for address in re.findall(r'HEXENTRY (\d+)', run.stdout)]
    assert run.returncode == 0 and actual == rows and starts == ([] if entry is None else [entry]), run.stdout
    print(f'{loader}: {len(actual)} runs, {sum(len(data) for _, data in actual)} bytes, entries {starts}')
    if loader == 'IntelHexLoader':
        reference_rows, start = examine_intel(reference.read_bytes())
        assert start == entry and sum(len(data) for _, data in reference_rows) == sum(len(data) for _, data in rows)
        observed = [(hex(address), len(data)) for address, data in reference_rows]
        print(f'Ghidra Intel exporter reread: {observed}')


def invalid_cases(binary, work, obj, data):
    path, side = work / 'reject.json', work / 'reject.bytes'
    side.write_bytes(data)
    cases = []

    def change(key, value):
        candidate = copy.deepcopy(obj)
        candidate[key] = value
        return candidate

    cases += [
        (change('bloodwork_project', 2), b'invalid Exsanguinate'),
        (change('sidecar_sha256', '0' * 64), b'sidecar digest'),
        (change('entry_points', ['0x11', '0x12']), b'start address'),
        (change('entry_points', ['0x11']), b'start address'),
        (change('entry', '0x100000000'), b'start address'),
        (change('entry', 'other:100'), b'start address'),
        (change('regions', [region(0xFFFFFFFF, 2, part(0, 0, 2))]), b'byte mapping'),
        (change('regions', [region(16, 2, part(1, 0, 2))]), b'byte mapping'),
        (change('regions', [region(16, 2, part(0, len(data), 1))]), b'byte mapping'),
        (change('regions', [region(16, 2, part(0, 0, 0))]), b'byte mapping'),
        (change('regions', [region(16, 2, part(0, 0, 2), part(1, 0, 1))]), b'byte mapping'),
        (change('regions', [region(16, 2, part(0, 0, 1)), region(17, 1)]), b'byte mapping'),
        (change('regions', [region(16, 2)]), b'byte mapping'),
        (change('regions', [dict(region(16, 2, part(0, 0, 2)), address='overlay:10')]), b'byte mapping'),
        (change('regions', [dict(region(16, 2), mapping='byte_mapped', mapped_from='0x20')]), b'byte mapping'),
    ]
    cmd = [binary, 'export-hex', path, side, 'intel']
    for candidate, diagnostic in cases:
        path.write_text(json.dumps(candidate), encoding='utf-8')
        run = subprocess.run(cmd, capture_output=True)
        assert run.returncode == 1 and not run.stdout and diagnostic in run.stderr, run
    duplicate = json.dumps(obj).replace('"entry":', '"entry": null, "entry":', 1)
    path.write_text(duplicate, encoding='utf-8')
    run = subprocess.run(cmd, capture_output=True)
    assert run.returncode == 1 and not run.stdout and b'invalid Exsanguinate' in run.stderr
    path.write_text(json.dumps(obj), encoding='utf-8')
    side.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    run = subprocess.run(cmd, capture_output=True)
    assert run.returncode == 1 and not run.stdout and b'sidecar digest' in run.stderr
    run = subprocess.run([*cmd[:-1], 'bad-format'], capture_output=True)
    assert run.returncode == 2 and not run.stdout and b'usage:' in run.stderr

    large = bytes(7 * 1024 * 1024)
    side.write_bytes(large)
    path.write_text(json.dumps(project([region(0, len(large), part(0, 0, len(large)))], large, None)),
                    encoding='utf-8')
    run = subprocess.run(cmd, capture_output=True)
    assert run.returncode == 1 and not run.stdout and b'interchange limits' in run.stderr


def main(binary, work, with_ghidra):
    first, second, third = bytes(range(32)), bytes(range(128, 147)), b'\x00\xff\xaa'
    rows = [(0xFFF8, first), (0x10024, second), (0x1000000, third)]
    entry = rows[1][0]
    seed = work / 'seed.hex'
    seed.write_bytes(b''.join([
        intel_record(4, 0, b'\x00\x01'), intel_record(0, 0x24, second),
        intel_record(4, 0, b'\x01\x00'), intel_record(0, 0, third),
        intel_record(4, 0, b'\x00\x00'), intel_record(0, 0xFFF8, first[:8]),
        intel_record(4, 0, b'\x00\x01'), intel_record(0, 0, first[8:]),
        intel_record(5, 0, entry.to_bytes(4, 'big')), intel_record(1, 0),
    ]))
    imported, packed = native_import(binary, seed, work / 'seed.bytes')
    assert mapped(imported, packed) == rows
    assert imported['entry'] == hex(entry)
    export(binary, 'direct-roundtrip', work, imported, packed, 'intel', rows, entry)

    # Reorder storage and regions, and put an uninitialized hole between two chunks in one region.
    data = third + second + first[11:] + b'unmapped' + first[:11]
    obj = copy.deepcopy(imported)
    obj['regions'] = [
        region(0x1000000, len(third), part(0, 0, len(third))),
        region(0x300, 16),
        region(0xFFF8, 44 + len(second), part(44, len(third), len(second)),
               part(11, len(third) + len(second), len(first) - 11),
               part(0, len(data) - 11, 11)),
    ]
    obj['regions'][1].pop('contents')
    obj['sidecar_sha256'] = hashlib.sha256(data).hexdigest()
    intel = export(binary, 'sparse', work, obj, data, 'intel', rows, entry)
    srec = export(binary, 'sparse', work, obj, data, 'srec', rows, entry, width=4)
    if with_ghidra:
        ghidra(work, intel, 'IntelHexLoader', rows, entry)
        ghidra(work, srec, 'MotorolaHexLoader', rows, None)

    for label, addr, entry, width in [
        ('sixteen', 0xFFFF, 0, 2), ('twenty-four', 0xFFFF, 0x10000, 3),
        ('ceiling', 0xFFFFFFFF, 0xFFFFFFFF, 4), ('no-entry', 0x10, None, 2),
    ]:
        one = project([region(addr, 1, part(0, 0, 1))], b'\x01', entry)
        for fmt in ('intel', 'srec'):
            export(binary, f'{label}-{fmt}', work, one, b'\x01', fmt,
                   [(addr, b'\x01')], entry, width)
    wide = bytes(0x100000)
    many = project([region(0, len(wide), part(0, 0, len(wide)))], wide, None)
    export(binary, 'count-s6', work, many, wide, 'srec', [(0, wide)], None, 3, '6')
    invalid_cases(binary, work, obj, data)
    print('hex export checks passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--ghidra', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='hex-export-check-') as temp:
        main(args.binary.resolve(), Path(temp).resolve(), args.ghidra)
