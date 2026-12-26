"""Compare Blood to Python zlib on installed Ghidra archive containers."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib


def read(path):
    blob = path.read_bytes()
    # All installed type libraries have short ASCII fields and one block.
    assert blob[:5] == b'\xac\xed\0\x05w'
    start = 6 + blob[5]
    assert struct.unpack_from('>QI', blob, 6) == (0x2e30212634e92c20, 1)
    cursor = 18
    fields = {}
    for key in ('name', 'content_type'):
        size, = struct.unpack_from('>H', blob, cursor)
        cursor += 2
        fields[key] = blob[cursor:cursor + size].decode('ascii')
        cursor += size
    fields['file_type'], fields['length'] = struct.unpack_from('>IQ', blob, cursor)
    assert cursor + 12 == start
    assert blob[start:start + 4] == b'PK\x03\x04'
    assert blob[start + 30:start + 41] == b'FOLDER_ITEM'
    stream = zlib.decompressobj(-15)
    payload = stream.decompress(blob[start + 41:])
    assert stream.eof and len(payload) == fields['length']
    assert stream.unused_data == struct.pack('<4sIII', b'PK\x07\x08', zlib.crc32(payload),
                                             len(blob) - start - 57, len(payload))
    return fields, payload


def check(sang, root, work):
    def reject(*args):
        p = subprocess.run([sang, 'packed', *args], capture_output=True, timeout=30)
        assert p.returncode in (1, 2) and p.stderr and not p.stdout, (args, p)

    archives = sorted(root.rglob('*.gdt'), key=lambda p: p.stat().st_size)
    assert archives, root
    total = 0
    for i, source in enumerate(archives):
        fields, payload = read(source)
        info = subprocess.check_output([sang, 'packed', 'info', source], timeout=30)
        assert json.loads(info) == fields, source
        dest = work / 'copy.gdt'
        subprocess.run([sang, 'packed', 'repack', source, dest], check=True, timeout=90)
        assert read(dest) == (fields, payload), source
        total += len(payload)
        dest.unlink()
        if i == 0:
            dest.write_bytes(b'preserve')
            reject('repack', source, dest)
            assert dest.read_bytes() == b'preserve'
            dest.unlink()
            data = source.read_bytes()
            for index in [0, 6 + data[5], 36 + data[5], -16, -12, -8, -4]:
                bad = bytearray(data)
                bad[index] ^= 1
                path = work / 'bad.gdt'
                path.write_bytes(bad)
                reject('repack', path, dest)
                assert not dest.exists()
    print(f'{len(archives)} archives, {total} unpacked bytes identical, 7 invalid inputs and overwrite refused')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sang')
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.sang, args.root, Path(tmp))
