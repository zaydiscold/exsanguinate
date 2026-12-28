"""Count the work the native engine and stock Ghidra do to turn the same bytes into the same C.

usage: python3 -I harness/engine_speed.py STOCK_DECOMP [--out FILE]

STOCK_DECOMP is Ghidra's console decompiler built with -O2 and without action tracing. Run engine_check.py first:
only functions whose C is byte-identical are timed. Each figure is the lowest of five runs of a whole process.
"""
import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dspec_check
import engine_check
import oracle
from dcore_check import functions
from rule_check import declarations


def cost(cmd, text, env):
    best, out = None, b''
    for _ in range(5):
        p = subprocess.run(['/usr/bin/time', '-l', *map(str, cmd)], input=text, capture_output=True, env=env, timeout=60)
        t, out = p.stderr.decode(errors='replace'), p.stdout
        row = [int(re.search(r'(\d+)\s+' + k, t)[1]) for k in ('instructions retired', 'cycles elapsed', 'peak memory')]
        best = row if best is None or row[0] < best[0] else best
    return best, out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('stock', type=Path)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    home = {'SLEIGHHOME': str(oracle.HOME)}
    rows = {}
    for path in sorted(oracle.FIXTURES.glob('*.xml')):
        tree = ET.parse(path)
        for name in functions(tree):
            key = f'{path.stem}.{name}'
            want, got = ((engine_check.WORK / 'engine' / f'{key}.{x}').read_bytes() for x in ('want', 'got'))
            if want != got:
                continue
            load = [f'load test file {path}', *oracle.setup(path, name)]
            with tempfile.TemporaryDirectory() as folder:
                image = dspec_check.inputs(path, name, tree, Path(folder) / 'code', aligned=True)
                decimal = str(int('option integerformat dec' in oracle.setup(path, name)))
                blood, text = cost([engine_check.RUN, 'raw', Path(oracle.HOME) / 'Ghidra/Processors',
                                    tree.find('.//binaryimage').get('arch'), name, decimal, *engine_check.printing(tree),
                                    *dspec_check.extras(path, name), *declarations(path, name), '--', *image],
                                   b'', dict(os.environ))
            assert text == want, key
            ghidra, text = cost([args.stock], '\n'.join([*load, 'decompile', 'print C', 'quit', '']).encode(), home)
            assert want in text, key
            opening, _ = cost([args.stock], '\n'.join([load[0], 'quit', '']).encode(), home)
            rows[key] = dict(blood=blood, ghidra=ghidra, ghidra_load_only=opening)
    total = {k: [sum(r[k][i] for r in rows.values()) for i in (0, 1)] for k in ('blood', 'ghidra', 'ghidra_load_only')}
    memory = {k: statistics.median(r[k][2] for r in rows.values()) for k in ('blood', 'ghidra')}
    summary = dict(functions=len(rows), instructions_and_cycles=total, median_peak_bytes=memory,
                   fewer_instructions_in_blood=sum(r['blood'][0] < r['ghidra'][0] for r in rows.values()),
                   fewer_cycles_in_blood=sum(r['blood'][1] < r['ghidra'][1] for r in rows.values()))
    print(json.dumps(summary, indent=1))
    if args.out:
        args.out.write_text(json.dumps(dict(summary=summary, functions=rows), indent=1) + '\n')


if __name__ == '__main__':
    main()
