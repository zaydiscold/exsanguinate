"""Produce linked offline examples with a local Exsanguinate release and Ghidra data."""
from pathlib import Path
import argparse
import json
import subprocess
from tempfile import TemporaryDirectory

from verify import BUILD, GHIDRA, PROCESSORS, demo


def examples(binary, archive):
    demo(binary)
    data = json.loads((BUILD / 'snapshot.json').read_text())
    gcd, = (item for item in data['functions'] if item['name'].lstrip('_') == 'gcd')
    entry = gcd['address']
    edits = {'version': 1, 'operations': [
        {'op': 'rename_function', 'address': entry, 'from': gcd['name'], 'name': 'greatest_common_divisor'},
        {'op': 'set_comment', 'address': entry, 'type': 'end-of-line',
         'text': 'Euclidean algorithm. Compare the remainder with the loop in demo.c.'},
        {'op': 'set_bookmark', 'address': entry, 'type': 'Note', 'category': 'Review',
         'description': 'Check the loop exit.'},
    ]}
    (BUILD / 'review.json').write_text(json.dumps(edits, indent=2) + '\n')

    def emit(filename, *args):
        payload = subprocess.check_output([binary, *args], timeout=60)
        if not payload:
            raise ValueError(f'Empty result for {filename}')
        (BUILD / filename).write_bytes(payload)
        return payload

    base, edited = BUILD / 'snapshot.json', BUILD / 'edited.json'
    emit('edited.json', 'script', base, BUILD / 'review.json')
    emit('annotations.csv', 'markup-table', 'export', edited)
    emit('compare.html', 'compare', base, edited, '--html')
    with TemporaryDirectory(dir=BUILD) as folder:
        history = Path(folder) / 'revisions'
        for project, title in [(base, 'Original sample'), (edited, 'Name and annotate the GCD loop')]:
            subprocess.check_output([binary, 'history', 'save', project, history, title], timeout=60)
        emit('history.html', 'history', 'browse', history)
        restored = Path(folder) / 'restored.json'
        subprocess.check_output([binary, 'history', 'export', history, '1', restored], timeout=60)
        if restored.read_bytes() != base.read_bytes():
            raise ValueError('Restored sample differs from the first revision')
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
    print('Verified the sample script, local history, comparison, RISC-V listing and type browser')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--archive', type=Path)
    args = parser.parse_args()
    examples(args.binary.resolve(), args.archive)
