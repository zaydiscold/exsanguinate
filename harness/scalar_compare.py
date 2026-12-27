"""Compare behavior after recompiling both tools' output for a fixed local C fixture."""
from pathlib import Path
import argparse
import itertools
import random
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SRC = HERE / 'samples/scalar.c'
NAMES = re.findall(r'^F (demo_\w+)\(', SRC.read_text(), re.M)
PRELUDE = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
typedef unsigned long ulong;
typedef unsigned int uint;
static bool carry64(uint64_t a, uint64_t b) {return a+b < a;}
#define CARRY8 carry64
"""
def run(args, **kw):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, **kw)
    if result.returncode:
        raise RuntimeError(f'{args[0]} exited {result.returncode}\n{result.stderr[-1200:]!r}')
    return result.stdout

def execute(folder, label, source, values):
    prefix = '_' if label == 'Ghidra' else ''
    calls = ''.join(f'    result[{i}] = {prefix}{name}(a, b);\n' for i, name in enumerate(NAMES))
    driver = f"""
int main(void) {{
  uint64_t a,b,result[{len(NAMES)}];
  while (fread(&a,8,1,stdin) && fread(&b,8,1,stdin)) {{
{calls}
    if (fwrite(result, sizeof(result), 1, stdout) != 1) return 1;
  }}
  return 0;
}}
"""
    file = folder / (label + '.c')
    exe = folder / label
    file.write_text(PRELUDE + source + driver)
    run(['clang','-arch','arm64','-std=c11','-O2','-fwrapv',file,'-o',exe])
    # The driver writes twelve words per pair. Supply a seekable input so the
    # two ends cannot block each other when their pipe buffers fill.
    with tempfile.TemporaryFile(dir=folder) as source_values:
        for pair in values:
            source_values.write(struct.pack('<QQ', *pair))
        source_values.seek(0)
        out = run([exe], stdin=source_values)
    if len(out) != 8*len(NAMES)*len(values):
        raise RuntimeError(f'{label} returned incomplete results')
    return list(struct.iter_unpack('<' + 'Q'*len(NAMES), out))

def compare(sang, folder):
    data = folder/'fixture.dylib'
    gh = folder/'output'
    gh.mkdir()
    run(['clang','-arch','arm64','-O2','-dynamiclib',SRC,'-o',data])
    text = run([sang,'decomp',data]).decode()
    log = run(['analyzeHeadless',folder,'Scalars','-import',data,'-deleteProject','-scriptPath',
               HERE/'ghidra','-postScript','SangScalars.java',gh])
    if f'SANG_SCALARS {len(NAMES)}'.encode() not in log:
        raise RuntimeError(log[-1000:])
    c = '\n'.join((gh/(name+'.c')).read_text() for name in NAMES)
    edge = [0,1,2,5,6,15,16,31,32,63,64,255,256,2**32-1,2**63-1,2**63,2**64-1]
    rng = random.Random(12003)
    values = list(itertools.product(edge, repeat=2))
    values.extend((rng.getrandbits(64),rng.getrandbits(64)) for _ in range(4096))
    ref = execute(folder,'Original',SRC.read_text(),values)
    failures = 0
    for label, out in [('Exsanguinate', text), ('Ghidra', c)]:
        got = execute(folder,label,out,values)
        wrong = [(NAMES[k], values[i], a, b) for i,(xs,ys) in enumerate(zip(ref,got))
                 for k, (a,b) in enumerate(zip(xs,ys)) if a != b]
        print(label, len(NAMES), 'functions', len(values), 'input pairs',
              len(NAMES)*len(values), 'returns', len(wrong), 'wrong', wrong[:2])
        failures += len(wrong)
    if failures:
        raise SystemExit(1)

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('sang')
    with tempfile.TemporaryDirectory(prefix='sang-scalar-') as d:
        compare(p.parse_args().sang, Path(d))
