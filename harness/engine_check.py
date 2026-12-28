"""Compare C printed by the whole native engine, from raw bytes, with C printed by Ghidra."""
import argparse
import collections
import concurrent.futures
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dspec_check
import oracle
from dcore_check import functions
from rule_check import declarations
from slot import slot

ROOT = oracle.ROOT
WORK = ROOT / 'build/lanes/dfinal'
RUN = WORK / 'run'
GHIDRA = WORK / 'judge'


def expected(path, name):
    commands = [f'load test file {path}', *oracle.setup(path, name), 'decompile', 'print C', 'quit', '']
    with slot('ghidra'):
        raw = subprocess.run([GHIDRA], input='\n'.join(commands).encode(), capture_output=True, timeout=60,
                             env={'SLEIGHHOME': str(oracle.HOME)}).stdout
    text = raw.split(b'[decomp]> print C\n')[-1].split(b'[decomp]> ')[0]
    if not text.endswith(b'}\n'):
        raise RuntimeError((path.name, name, raw[-300:]))
    return text


def printing(tree):
    """Image facts that only the printer reads."""
    for c in tree.iter('bytechunk'):
        if c.get('readonly') == 'true':
            at = int(c.get('offset'), 0)
            yield f'rodata:{at}:{at + len(bytes.fromhex(c.text))}'


def native(path, name, tree):
    with tempfile.TemporaryDirectory() as folder:
        image = dspec_check.inputs(path, name, tree, Path(folder) / 'code', aligned=True)
        decimal = str(int('option integerformat dec' in oracle.setup(path, name)))
        r = subprocess.run([RUN, 'raw', Path(oracle.HOME) / 'Ghidra/Processors',
                            tree.find('.//binaryimage').get('arch'), name, decimal,
                            *printing(tree), *dspec_check.extras(path, name), *declarations(path, name), '--', *image],
                           capture_output=True, timeout=60)
    (WORK / 'engine' / f'{path.stem}.{name}.err').write_bytes(r.stderr)
    return r.stdout if r.returncode == 0 else b'ERROR ' + (r.stderr.strip() or str(r.returncode).encode())[:200]


def replay(item):
    path, name, tree = item
    return expected(path, name), native(path, name, tree)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('names', nargs='*')
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--jobs', type=int, default=3)
    args = parser.parse_args()
    if args.build or not RUN.exists() or not GHIDRA.exists():
        from dfinal_check import compile_judge
        WORK.mkdir(parents=True, exist_ok=True)
        compile_judge()
        subprocess.run([sys.executable, '-I', 'harness/lane.py', 'dfinal', 'run', 'dfinal.main', RUN],
                       cwd=ROOT, check=True)
    items = [(p, n, tree) for p in sorted(oracle.FIXTURES.glob('*.xml')) for tree in [ET.parse(p)]
             for n in functions(tree) if not args.names or n in args.names or p.stem in args.names]
    assert args.names or len(items) == 158
    start = time.monotonic()
    exact, causes = [], collections.Counter()
    out = WORK / 'engine'
    out.mkdir(exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for (path, name, _), (want, got) in zip(items, pool.map(replay, items)):
            key = f'{path.stem}.{name}'
            (out / f'{key}.want').write_bytes(want)
            (out / f'{key}.got').write_bytes(got)
            if want == got:
                exact.append((want, got))
                continue
            at = next((i for i, (x, y) in enumerate(zip(want, got)) if x != y), min(len(want), len(got)))
            cause = got[:60].decode(errors='replace') if got.startswith(b'ERROR') else 'different C'
            causes[cause] += 1
            print(key, got[:120] if got.startswith(b'ERROR') else (at, want[at:at + 60], got[at:at + 60]))
    for want, got in exact[:3]:
        assert want != got[:-2] + b'!\n', 'a planted change went unnoticed'
    print(f'Raw bytes to C: {len(exact)}/{len(items)} byte exact in {time.monotonic() - start:.1f}s', dict(causes))
    return int(len(exact) != len(items))


if __name__ == '__main__':
    sys.exit(main())
