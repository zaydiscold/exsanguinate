"""Produce linked offline examples with a local Exsanguinate release and Ghidra data."""
from pathlib import Path
import argparse
import json
import subprocess

from verify import BUILD, GHIDRA, PROCESSORS, demo


def examples(binary, archive):
    demo(binary)
    data = json.loads((BUILD / 'snapshot.json').read_text())
    first = data['functions'][0]
    first['original_name'] = first['name']
    first['name'] = 'greatest_common_divisor'
    data['comments'] = [dict(address=first['address'], type='pre',
                             text='Euclidean algorithm. Compare the remainder with the loop in demo.c.')]
    data['bookmarks'] = [dict(address=first['address'], type='Note', category='Review',
                              description='Check the loop exit.')]
    (BUILD / 'edited.json').write_text(json.dumps(data, ensure_ascii=False))

    def emit(filename, *args):
        payload = subprocess.check_output([binary, *args], timeout=60)
        if not payload:
            raise ValueError(f'Empty result for {filename}')
        (BUILD / filename).write_bytes(payload)
        return payload

    emit('edited.html', 'workbench', BUILD / 'edited.json')
    diff = json.loads(emit('comparison.json', 'compare', BUILD / 'snapshot.json', BUILD / 'edited.json'))
    pair, = [row for row in diff['matched'] if row['renamed']]
    assert pair['annotations'] == 'changed' and pair['body'] == 'unchanged', pair
    emit('types.html', 'typeview', GHIDRA / 'Features/Base/data/typeinfo/generic/generic_clib_64.gdt')
    # addi a0, zero, 1 and ret
    (BUILD / 'riscv.bin').write_bytes(bytes.fromhex('1305100067800000'))
    emit('riscv.html', 'raw', PROCESSORS, 'RISCV:LE:64:default', BUILD / 'riscv.bin', '0x1000')
    if archive:
        emit('packed.json', 'import-gzf', archive.resolve())
        emit('packed.html', 'workbench', BUILD / 'packed.json')
    print('Demo, saved edits, version comparison, RISC-V listing and type browser verified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--archive', type=Path)
    args = parser.parse_args()
    examples(args.binary.resolve(), args.archive)
