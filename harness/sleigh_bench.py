"""Compare just the SLEIGH operations both programs implement, on the same bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import xml.etree.ElementTree as ET

# The first two targets keep the original Apple Clang object format and flags.
NATIVE = [('x86_64', 'x86:LE:64:default'), ('arm64', 'AARCH64:LE:64:v8A')]
CROSS = [
    ('armv7', 'ARM:LE:32:v7'),
    ('riscv32', 'RISCV:LE:32:default'), ('riscv64', 'RISCV:LE:64:default'),
    ('mips', 'MIPS:BE:32:default'), ('mipsel', 'MIPS:LE:32:default'),
    ('mips64', 'MIPS:BE:64:default'), ('mips64el', 'MIPS:LE:64:default'),
    ('powerpc', 'PowerPC:BE:32:default'), ('powerpc64', 'PowerPC:BE:64:default'),
    ('sparc', 'sparc:BE:32:default'),
]

def run(args):
    return subprocess.run(args, capture_output=True, check=True, timeout=60).stdout

def timed(args, memory=False):
    rss = None
    if memory:
        result = subprocess.run(['/usr/bin/time', '-l', *args], capture_output=True,
                                check=True, timeout=60)
        size = re.search(rb'(\d+)\s+maximum resident set size', result.stderr)
        if not size:
            raise RuntimeError('Expected macOS /usr/bin/time -l RSS in bytes')
        rss = int(size[1])
        row = result.stdout.decode().split()
    else:
        row = run(args).decode().split()
    d = dict(zip(row[::2], row[1::2]))
    def ms(name):
        return float(d[name+'_us']) / 1000 if name+'_us' in d else float(d[name]) * 1000
    return (d['instructions'], d['ops'], d['check']), (ms('load'), ms('decode'), rss)

def bench(opts, id_, code):
    defs = [x for f in opts.root.glob('*/data/languages/*.ldefs') for x in ET.parse(f).findall('language')
            if x.get('id') == id_]
    spec, = defs
    sla, = opts.root.glob('*/data/languages/'+spec.get('slafile'))
    settings = [e.attrib['name']+'='+e.attrib['val'] for e in
                ET.parse(sla.parent/spec.get('processorspec')).findall('context_data/context_set/set')]
    def commands(mode):
        return ([opts.sang, mode, sla, code,'4096',*settings], [opts.judge,sla,code,'4096',mode,*settings])
    a, b = commands('sweep')
    output = run(a)
    if not output or output != run(b):
        raise RuntimeError(id_ + ' different listing or p-code')
    record = dict(language=id_, input_sha256=hashlib.sha256(code.read_bytes()).hexdigest(),
                  listing_sha256=hashlib.sha256(output).hexdigest(), lines=output.count(b'\n'))
    if opts.compare_only:
        print(id_, record['lines'], 'matching listing lines')
        return record
    calls = commands('time')
    expected, _ = timed(calls[1])
    if int(expected[0]) == 0:
        raise RuntimeError('no instructions')
    runs = [[], []]
    for i in range(opts.pairs):
        if os.getloadavg()[0] > 30:
            raise RuntimeError('host too busy for timing')
        for k in [i%2, 1-i%2]:
            key, times = timed(calls[k], opts.memory)
            if key != expected:
                raise RuntimeError(f'inconsistent work: {key} vs {expected}')
            runs[k].append(times)
    print(id_, record['input_sha256'], *expected, 'lines', record['lines'])
    record.update(instructions=int(expected[0]), ops=int(expected[1]), checksum=expected[2])
    for label, pairs in zip(('Blood','C++'),runs):
        loads, decodes, rss = zip(*pairs)
        stats = dict(load_ms=statistics.median(loads), decode_ms=statistics.median(decodes),
                     load_samples_ms=loads, decode_samples_ms=decodes)
        if opts.memory:
            stats.update(peak_rss_bytes=statistics.median(rss), peak_rss_samples_bytes=rss)
        print(label, 'load, decode (ms)', round(stats['load_ms'], 3), round(stats['decode_ms'], 3),
              'median peak RSS (bytes)', stats.get('peak_rss_bytes', 'not measured'))
        record[label] = stats
    return record

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('sang')
    p.add_argument('judge')
    p.add_argument('root',type=Path)
    p.add_argument('--pairs',type=int,default=10)
    p.add_argument('--extended', action='store_true', help='include ten freestanding LLVM ELF targets')
    p.add_argument('--llvm-bin', type=Path, default=Path('/opt/homebrew/opt/llvm/bin'))
    p.add_argument('--compare-only', action='store_true', help='verify full outputs without timing')
    p.add_argument('--memory', action='store_true', help='capture process peak RSS via macOS time -l')
    p.add_argument('--json', type=Path, help='write verified samples and binary identities')
    opts = p.parse_args()
    if opts.pairs < 2 or opts.pairs%2:
        p.error('use a positive even number of pairs')
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for arch, id_ in NATIVE + (CROSS if opts.extended else []):
            obj, code = Path(tmp)/(arch+'.o'), Path(tmp)/(arch+'.bin')
            src = Path(__file__).parent/'bench_fixture.c'
            if (arch, id_) in NATIVE:
                compiler, section = ['clang', '-arch', arch], '__TEXT,__text'
            else:
                compiler = [opts.llvm_bin / 'clang', f'--target={arch}-none-elf', '-ffreestanding']
                section = '.text'
            run([*compiler, '-O2', '-c', src, '-o', obj])
            run([opts.llvm_bin/'llvm-objcopy', '--dump-section', f'{section}={code}', obj])
            snippet = code.read_bytes()
            if not snippet:
                raise RuntimeError('no code in fixture')
            code.write_bytes(snippet * max(1,240000//len(snippet)))
            results.append(bench(opts,id_,code))
    if opts.json:
        executables = {}
        for name, path in [('Blood', opts.sang), ('C++', opts.judge)]:
            data = Path(path).read_bytes()
            executables[name] = dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        opts.json.write_text(json.dumps(dict(pairs=0 if opts.compare_only else opts.pairs, executables=executables,
                                            results=results), indent=2) + '\n')
