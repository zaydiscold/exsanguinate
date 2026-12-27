"""Compare function starts with intact symbol tables, including a disconnected function and an aligned data island."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

LLVM = Path('/opt/homebrew/opt/llvm/bin')
HERE = Path(__file__).resolve().parent


def run(*cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise RuntimeError(f'{cmd[0]}: {p.stdout[-450:]} {p.stderr[-450:]}')
    return p.stdout + (p.stderr if str(cmd[0]) == "analyzeHeadless" else "")


def make(folder, arch):
    # A data island contains a call encoding and the unreachable destination
    # looks like a function. Only the four .type entries are functions.
    arm = arch == 'aarch64'
    call, jump = ('bl', 'b') if arm else ('call', 'jmp')
    head = 'stp x29, x30, [sp, #-16]!' if arm else 'push %rbp; mov %rsp, %rbp'
    tail = 'ldp x29, x30, [sp], #16' if arm else 'pop %rbp'
    ret = 'mov w0, #7' if arm else 'mov $7, %eax'
    data = '.word 0x94000001' if arm else '.byte 0xe8,0,0,0,0'
    src = folder / 'example.s'
    src.write_text(f"""
.text
.global _start
.type _start,%function
_start:
 {head}
 {call} visible
 {jump} .Ldone
 {call} fake
.Ldone:
 {tail}
 ret
.p2align 4
.type visible,%function
visible:
 {head}
 {call} nested
 {tail}
 ret
.p2align 4
.type nested,%function
nested:
 {ret}
 ret
.p2align 4
.type island,%object
island:
 {data}
 {call} fake
.p2align 4
.type fake,%object
fake:
 {head}
 {ret}
 {tail}
 ret
.p2align 4
.type unreachable,%function
unreachable:
 {head}
 {ret}
 {tail}
 ret
""")
    obj, full, stripped = (folder / (arch + ext) for ext in ('.o', '.full', '.elf'))
    run('clang', '-target', arch + '-linux-gnu', '-c', src, '-o', obj)
    run('ld.lld', '-static', '-e', '_start', '-o', full, obj)
    symbols = {line.split()[-1]: int(line.split()[0], 16)
               for line in run(LLVM / 'llvm-nm', '--defined-only', full).splitlines()}
    truth = {symbols[n] for n in ('_start', 'visible', 'nested', 'unreachable')}
    run(LLVM / 'llvm-strip', '--strip-all', '-o', stripped, full)
    return full, stripped, symbols, truth


def compare(binary, folder, arch, headless):
    full, stripped, symbols, truth = make(folder, arch)
    entry = symbols['_start']

    def report(tool, found):
        print(arch, tool, 'true', len(found & truth), 'missed', len(truth - found),
              'extra', len(found - truth), 'missing', sorted(hex(x-entry) for x in truth-found),
              'unexpected', sorted(hex(x-entry) for x in found-truth))

    original = json.loads(run(binary, 'analyze', full))['functions']
    assert {int(f['address'], 16) for f in original} == truth, original
    rows = json.loads(run(binary, 'analyze', stripped))['functions']
    found = {int(f['address'], 16) for f in rows}
    report('Exsanguinate', found)
    assert found == truth, rows
    assert {int(line.split()[0], 16) for line in run(binary, 'functions', stripped).splitlines()} == found
    for f in rows:
        evidence = {entry: 'entry', symbols['unreachable']: 'pattern'}
        assert f['start_evidence'] == evidence.get(int(f['address'], 16), 'reachable-call')
    if headless:
        listing = folder / (arch + '.txt')
        log = run('analyzeHeadless', folder, arch, '-import', stripped, '-max-cpu', '1',
            '-scriptPath', HERE / 'ghidra', '-postScript', 'SangFunctionStarts.java', listing, '-deleteProject')
        if not listing.exists(): raise RuntimeError("\n".join(x for x in log.splitlines() if "SangFunctionStarts" in x or "ERROR" in x))
        ghidra = {int(line.split()[0], 16) for line in listing.read_text().splitlines()}
        assert entry in ghidra, ghidra
        report('Ghidra', ghidra)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--headless', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='exsanguinate-strip-') as tmp:
        for arch in ['x86_64', 'aarch64']:
            compare(args.binary, Path(tmp), arch, args.headless)
