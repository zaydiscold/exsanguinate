"""Verify optimized unsigned division using fresh arm64 and x86-64 compiler output."""
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile

DIVISORS = (3,5,7,10,13,17,19,31,37,41,53,81,89,97,103,123,125,127,137,257,1009,65537)
MASK = (1 << 64) - 1
HERE = Path(__file__).resolve().parent

def run(args, **kw):
    p = subprocess.run(args,capture_output=True,timeout=90,**kw)
    if p.returncode:
        raise RuntimeError(f'{p.returncode}: {p.stderr[:400]!r}')
    return p.stdout

def check(sang, folder):
    src = folder/'ops.c'
    names = []
    values = set([0,1,2,1<<63,MASK-1,MASK])
    code = '#include <stdint.h>\n'
    for d in DIVISORS:
        for x in (d, 2*d, MASK//d*d, (1<<63)//d*d):
            values.update(v for v in (x-1,x,x+1) if 0 <= v <= MASK)
        for op, symbol in [('quot','/'),('rem','%')]:
            name = f'{op}_{d}'
            code += f'uint64_t {name}(uint64_t a) {{return a {symbol} {d};}}\n'
            names.append((name,d,op))
    src.write_text(code)
    rng = random.Random(20261226)
    values = sorted(values) + [rng.getrandbits(64) for _ in range(4096)]
    stream = b''.join(struct.pack('<Q',v) for v in values)
    for arch in ['arm64','x86_64']:
        obj = folder/f'{arch}.dylib'
        run(['clang','-O2','-dynamiclib','-arch',arch,src,'-o',obj])
        listing = run([sang,'decomp',obj]).decode()
        recovered = 0
        for name,d,op in names:
            body = re.search(r'\b'+name+r'\([^)]*\) \{(.*?)\n\}', listing, re.S)
            if not body:
                raise ValueError('missing '+name)
            literal = re.search(r' / (0x[0-9a-f]+|[0-9]+)[uUlL]*;', body[1])
            if op=='quot' and literal and int(literal[1],0)==d:
                recovered += 1
        test = folder/'test.c'
        test.write_text('#include "decomp_rt.h"\n#include <stdio.h>\n'+listing+
            '\nint main(void){uint64_t a; while(fread(&a,8,1,stdin)){uint64_t v[]={'+
            ','.join(name+'(a)' for name,_,_ in names)+'}; fwrite(v,sizeof(v),1,stdout);} return 0;}')
        run(['clang','-I',HERE,'-O2',test,'-o',folder/'test'])
        # A blocked stdin write can starve the much larger stream of results.
        with tempfile.TemporaryFile(dir=folder) as inputs:
            inputs.write(stream)
            inputs.seek(0)
            data = run([folder/'test'], stdin=inputs)
        if len(data)!=8*len(values)*len(names):
            raise ValueError('truncated results')
        for x,row in zip(values,struct.iter_unpack('<'+'Q'*len(names),data)):
            for result,(name,d,op) in zip(row,names):
                want = x//d if op=='quot' else x%d
                if result!=want:
                    raise ValueError((arch,name,x,result,want))
        print(arch, recovered, 'of',len(DIVISORS),'direct quotients,',len(values)*len(names),'correct returns')
        if recovered != len(DIVISORS):
            raise ValueError('expected division expressions are missing')

if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='sang-divopt-') as d:
        check(sys.argv[1],Path(d))
