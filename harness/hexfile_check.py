"""Synthetic interchange check. Add --ghidra to compare real loader blocks and entries."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]).resolve()


def intel(kind, addr, data=b''):
    body = bytes([len(data)]) + addr.to_bytes(2, 'big') + bytes([kind]) + data
    return ':' + body.hex() + f'{-sum(body) & 255:02x}'


def srec(kind, addr, data=b''):
    width = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}[kind]
    body = bytes([width + len(data) + 1]) + addr.to_bytes(width, 'big') + data
    return f'S{kind}' + body.hex() + f'{~sum(body) & 255:02x}'


def judge(src, loader, rows, entries):
    cmd = [sys.executable, ROOT/'harness/slot.py', 'ghidra', '--', 'analyzeHeadless',
           src.parent, 'HexTest', '-import', src, '-loader', loader,
           '-processor', 'x86:LE:32:default', '-noanalysis', '-scriptPath',
           ROOT/'harness/hexfile', '-postScript', 'HexRows.java', '-deleteProject']
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    actual = [(int(a), b) for a, b in re.findall(r'HEXROW (\d+) ([0-9a-f]+)', result.stdout)]
    starts = list(map(int, re.findall(r'HEXENTRY (\d+)', result.stdout)))
    assert result.returncode == 0 and sorted(actual) == rows and starts == entries, result.stdout
    print(loader, actual, starts)


def mapped(obj, side):
    assert obj['sidecar_sha256'] == hashlib.sha256(side).hexdigest()
    return [(int(r['address'], 16) + c['relative'],
             side[c['file_offset']:c['file_offset'] + c['length']].hex())
            for r in obj['regions'] for c in r['contents']]


def check(d, loader, lines, rows, entry):
    src = d / ('sample.hex' if loader == 'IntelHexLoader' else 'sample.srec')
    src.write_text('\r\n'.join(lines).upper())
    side = src.with_suffix(src.suffix + '.bytes')
    cmd = [BIN, 'import-hex', src, side]
    project = d/'project.json'
    project.write_bytes(subprocess.check_output(cmd))
    obj = json.loads(project.read_bytes())
    data = side.read_bytes()
    assert obj['source'] == 'hexfile' and mapped(obj, data) == rows
    assert obj['entry_points'] == [hex(entry)] and obj['entry'] == hex(entry)
    assert subprocess.run(cmd, capture_output=True).returncode and side.read_bytes() == data
    obj['name'] = 'Edited'
    project.write_text(json.dumps(obj))
    xml = d/'edited.xml'
    xml.write_bytes(subprocess.check_output([BIN, 'export-xml', project, side]))
    back = json.loads(subprocess.check_output([BIN, 'import-xml', xml, side]))
    assert back['name'] == 'Edited' and mapped(back, data) == rows and back['entry'] == hex(entry)
    if '--ghidra' in sys.argv:
        judge(src, loader, rows, [entry] if loader == 'IntelHexLoader' else [])


def main(d):
    check(d, 'IntelHexLoader', [
        intel(2, 0, b'\x01\x00'), intel(0, 16, b'AB'), intel(0, 18, b'C'),
        intel(4, 0, b'\x00\x02'), intel(0, 32, b'DE'),
        intel(5, 0, bytes.fromhex('00020020')), intel(1, 0)],
        [(4112, '414243'), (131104, '4445')], 131104)
    check(d, 'MotorolaHexLoader', [
        srec(0, 0, b'Test'), srec(1, 16, b'AB'), srec(1, 18, b'C'),
        srec(2, 131104, b'DE'), srec(3, 0x1000000, b'F'), srec(5, 4), srec(7, 16)],
        [(16, '414243'), (131104, '4445'), (16777216, '46')], 16)
    src, side = d/'extra', d/'extra.bytes'
    cmd = [BIN, 'import-hex', src, side]
    row = intel(0, 0, b'xy')
    motor = srec(1, 0, b'xy')
    for lines in [[row[:-2]+'00'], [motor[:-2]+'00'], [row, row], [row, motor],
                  [motor, srec(6, 2)], [row, intel(1, 0), row], [row[:-1]],
                  [intel(4, 0, b'\xff\xff'), intel(0, 65535, b'xy')]]:
        src.write_text('\n'.join(lines))
        bad = subprocess.run(cmd, capture_output=True)
        assert bad.returncode == 1 and not bad.stdout and not side.exists(), lines
    for lines, entry in [([intel(0, 2, b'z'), row, intel(3, 0, bytes.fromhex('00100002'))], 258),
                         ([motor, srec(6, 1), srec(9, 0)], 0), ([motor, srec(8, 5)], 5)]:
        src.write_text('\n'.join(lines))
        assert json.loads(subprocess.check_output(cmd))['entry'] == hex(entry)
        assert side.read_bytes() == (b'xyz' if entry == 258 else b'xy')
        side.unlink()
    print('hexfile interchange passed')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=ROOT/'build') as tmp:
        main(Path(tmp).resolve())
