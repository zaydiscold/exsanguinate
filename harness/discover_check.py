"""Measure discovery on fresh linked programs, with symbols reserved for scoring."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import heldout_check as bench

SOURCE = """
#define F __attribute__((noinline,used))
typedef unsigned U;
typedef U (*Op)(U);
volatile U state;
F U increase(U x) { return x + 7; }
F U decrease(U x) { return x - 5; }
F U times(U x) { return increase(x) * decrease(x); }
F U forward(U x) { return times(x + 3); }
F U split(U x) { return x & 1 ? increase(x) : decrease(x); }
F U twice(U x) { return forward(x) + split(x); }
F U lower(U x) { return x < 42 ? x : 42; }
F U unpack(U x) { return (x >> 5) | (x << 27); }
F U run(U x) { U v = 0; while (x) { v += x % 7; x /= 7; } return v; }
F U invert(U x) { return ~x; }
F int locate(const U *p, int n, U v) {
    for (int i=0; i<n; ++i) if (p[i]==v) return i;
    return -1;
}
F U accumulate(const U *p, int n) {
    U v = 0; for (int i=0; i<n; ++i) v += p[i]; return v;
}
F float inner(const float *a, const float *b, int n) {
    float v = 0; for (int i=0; i<n; ++i) v += a[i]*b[i]; return v;
}
F void scale(float *a, unsigned n, float x) {
    for (U i=0; i<n; ++i) a[i] *= x;
}
F U save(U x) { volatile U t[20]; t[0]=x; t[19]=x*5; return t[0]+t[19]; }
F U select_op(U x) {
    switch(x) {
        case 1: return run(x); case 3: return twice(x); case 4: return save(x);
        case 6: return times(x); case 7: return state; default: return x;
    }
}
Op table[] = {lower, unpack, invert};
F U apply(U x) { return table[x % 3](x); }
__attribute__((constructor)) static void setup(void) { state = twice(10); }
"""


LEAVES = """
#define F __attribute__((noinline,used))
typedef unsigned U;
F U clip(U x, U m) { return x < m ? x : m; }
F U offset(U x) { return x + 42; }
F U dispatch(U x) { return offset(x + 1); }
F float square(float x) { return x*x; }
F float combine(float x, float y) { return square(x) + square(y); }
F U count(const char *s) { U n=0; while (*s++) ++n; return n; }
F int order(int a, int b) { return (a > b) - (a < b); }
F void fill(U *p, U n, U v) { while (n--) *p++ = v; }
F U sum(U *p, U n) { U v=0; for (U i=0; i<n; ++i) v += p[i]; return v; }
F float minimum(float x, float y) { return x < y ? x : y; }
F U odd(U x) { return x & 1; }
F void copy3(float *p, float *q) { p[0]=q[0]; p[1]=q[1]; p[2]=q[2]; }
"""


def run(*args):
    return subprocess.check_output(args, text=True, timeout=30)


def listing(binary, file):
    return {int(row.split()[0], 16) for row in run(binary, 'functions', file).splitlines()}


def evidence(binary, file):
    rows = json.loads(run(binary, 'analyze', file))['functions']
    result = {int(f['address'], 16): f['start_evidence'] for f in rows}
    assert len(rows) == len(result) and all(result.values())
    assert set(result) == listing(binary, file)
    tagged = run(binary, 'functions', file, '--evidence').splitlines()
    assert result == {int(row.split()[0], 16): row.rsplit('\t', 1)[1] for row in tagged}
    return result


def compare(truth, found):
    return len(truth & found), sorted(truth - found), sorted(found - truth)


def make(folder, binary, arch, opt, baseline, unit):
    tag = arch + '-' + opt + '-' + unit[0]
    full, stripped, target = [folder / (tag + ext) for ext in ('.full', '.strip', '.dylib')]
    run(bench.CLANG, '-arch', arch, '-' + opt, '-dynamiclib', '-Wl,-no_exported_symbols',
        folder / (unit + '.c'), '-o', full)
    run(bench.LLVM / 'llvm-strip', '--strip-all', '-o', stripped, full)
    bench.without_start_hints(stripped, target)
    base, code = bench.macho_text(full)
    assert (base, code) == bench.macho_text(target)
    assert not bench.text_symbols(target, folder / (tag + '.nm.json'))
    symbols = bench.text_symbols(full, folder / (tag + '.full.json'))
    truth = {addr - base for addr in symbols.values()}
    assert len(truth) == (18 if unit == 'sample' else 12), symbols
    assert {a - base for a in listing(binary, stripped) if base <= a < base + len(code)} == truth
    if baseline:
        for file in (full, stripped):
            for mode in ('functions', 'analyze'):
                assert run(binary, mode, file) == run(baseline, mode, file), (file, mode)
    rows = evidence(binary, target)
    found = {a - base for a in rows if base <= a < base + len(code)}
    hits, missing, extra = compare(truth, found)
    print(tag, hits, len(missing), len(extra), 'missing', [n for n, a in symbols.items() if a-base in missing],
          'extra', extra, sorted(set(rows.values())), flush=True)
    assert not missing and not extra, rows
    if unit == 'sample':
        assert {'initializer', 'pointer-table', 'reachable-call', 'pattern'} <= set(rows.values())
    if opt == 'O2' and unit == 'sample':
        assert 'tail-branch' in rows.values()
        exported = folder / (tag + '.public')
        masked = folder / (tag + '.masked')
        run(bench.CLANG, '-arch', arch, '-O2', '-dynamiclib', folder / 'sample.c', '-o', exported)
        bench.without_start_hints(exported, masked)
        public = evidence(binary, masked)
        assert list(public.values()).count('export') == 17, public
    planted = (truth - {min(truth)}) | {len(code), len(code)+1}
    assert compare(truth, planted) == (len(truth)-1, [min(truth)], [len(code), len(code)+1])
    return target, truth


def controls(folder, binary, arch):
    """A real call, an interior address, a truncated path and a leaked callee."""
    arm = arch == 'arm64'
    call = 'bl' if arm else 'call'
    bad = '.long 0xffffffff' if arm else '.byte 0x0f'
    move = 'mov w0, #12' if arm else 'mov $12, %eax'
    src = folder / 'paths.s'
    src.write_text(f"""
.text
.globl root
root:
 {call} real
 {call} bad
 {call} root+{4 if arm else 1}
 ret
real:
 {move}
 ret
 {'.long 0xffffffff' if arm else '.byte 0x0f, 0xff, 0xff, 0xff'}
hidden:
 {move}
 ret
.globl other
other:
 {move}
 ret
bad:
 {call} hidden
 {bad}
""")
    for system in ('linux-gnu', 'windows-msvc'):
        obj = folder / 'paths.o'
        target = folder / 'paths.bin'
        cpu = 'aarch64' if arm else 'x86_64'
        run('clang', '-target', cpu + '-' + system, '-c', src, '-o', obj)
        if system.startswith('linux'):
            full = folder / 'paths.full'
            run('ld.lld', '-static', '-e', 'root', obj, '-o', full)
            run(bench.LLVM / 'llvm-strip', '--strip-all', '-o', target, full)
        else:
            run('lld-link', '/entry:root', '/nodefaultlib', '/subsystem:console', '/export:other',
                '/out:' + str(target), obj)
        rows = evidence(binary, target)
        root = min(rows)
        expected = {root: 'entry', root + 16: 'reachable-call'}
        if system.startswith('windows'):
            expected[root + (36 if arm else 32)] = 'export'
        assert rows == expected, (arch, system, rows, expected)


def switches(folder, binary, arch):
    """Case labels, a delayed prologue and non-pointer integers all decode to returns."""
    arm = arch == 'arm64'
    assembly = """
    cmp w0, #2
    b.hi Ldefault
    adrp x9, Ltable@PAGE
    add x9, x9, Ltable@PAGEOFF
    adr x10, Lfirst
    ldrb w11, [x9, x0]
    add x10, x10, x11, lsl #2
    br x10
Lfirst:
    mov w0, #10
    ret
Lsecond:
    mov w0, #11
    ret
Lthird:
    mov w0, #12
    ret
Ldefault:
    mov w0, #13
    ret
    .long 0xffffffff
Ldecoy:
    mov w0, #7
    ret
    .section __TEXT,__const
Ltable:
    .byte 0,2,4
""" if arm else """
    cmp $2, %edi
    ja Ldefault
    lea Ltable(%rip), %rax
    movslq (%rax,%rdi,4), %rcx
    add %rcx, %rax
    jmp *%rax
Lfirst:
    mov $10, %eax
    ret
Lsecond:
    push %rbp
    mov %rsp, %rbp
    pop %rbp
    ret
Lthird:
    xor %eax, %eax
    ret
Ldefault:
    mov $13, %eax
    ret
    .byte 0x0f,0xff,0xff,0xff
Ldecoy:
    mov $7, %eax
    ret
    .p2align 2
    .data_region jt32
Ltable:
    .long Lfirst-Ltable, Lsecond-Ltable, Lthird-Ltable
    .end_data_region
"""
    src, full, masked = [folder / ('switch' + ext) for ext in ('.s', '.full', '.masked')]
    src.write_text('.text\n.globl _root\n_root:\n' + assembly + """
.data
.p2align 3
.quad _root
.quad 0x1122334455667788, 0x7766554433221100
""")
    run(bench.CLANG, '-arch', arch, '-dynamiclib', '-Wl,-no_exported_symbols', src, '-o', full)
    bench.without_start_hints(full, masked)
    base, code = bench.macho_text(masked)
    decoy = bytes.fromhex('e0008052c0035fd6' if arm else 'b807000000c3')
    address = base + code.index(decoy)
    data = masked.read_bytes()
    sentinel = struct.pack('<QQ', 0x1122334455667788, 0x7766554433221100)
    assert data.count(sentinel) == 1
    masked.write_bytes(data.replace(sentinel, struct.pack('<QQ', address, base)))
    assert listing(binary, masked) == {base}, run(binary, 'functions', masked, '--evidence')


def dispatch_tables(folder, binary, arch):
    """An indexed jump, an indexed call, unused callbacks and an interior pointer."""
    arm = arch == 'arm64'
    jump = """
    and x0, x0, #1
    adrp x9, Ldispatch@PAGE
    add x9, x9, Ldispatch@PAGEOFF
    ldr x10, [x9, x0, lsl #3]
    br x10
Lfirst:
    mov w0, #1
    ret
Lsecond:
    mov w0, #2
    ret
_apply:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    and x0, x0, #1
    adrp x10, Lcallbacks@PAGE
    add x10, x10, Lcallbacks@PAGEOFF
    ldr x11, [x10, x0, lsl #3]
    blr x11
    ldp x29, x30, [sp], #16
    ret
""" if arm else """
    and $1, %edi
    lea Ldispatch(%rip), %r13
    jmp *(%r13,%rdi,8)
Lfirst:
    mov $1, %eax
    ret
Lsecond:
    mov $2, %eax
    ret
_apply:
    push %rbp
    mov %rsp, %rbp
    and $1, %edi
    lea Lcallbacks(%rip), %r10
    call *(%r10,%rdi,8)
    pop %rbp
    ret
"""
    move = 'mov w0, #11' if arm else 'mov $11, %eax'
    step = 'add w0, w0, #1' if arm else 'add $1, %eax'
    src, full, masked = [folder / ('tables' + ext) for ext in ('.s', '.full', '.masked')]
    src.write_text(f"""
.text
.globl _root
_root:
{jump}
_one:
    {move}
Linside:
    {step}
    ret
_two:
    {move}
    ret
_three:
    {move}
    ret
_four:
    {move}
    ret
.data
.p2align 3
Ldispatch:
    .quad Lfirst, Lsecond
Lcallbacks:
    .quad _one, _two
    .quad 0
    .quad _three, _four, Linside
""")
    run(bench.CLANG, '-arch', arch, '-dynamiclib', '-Wl,-no_exported_symbols', src, '-o', full)
    symbols = bench.text_symbols(full, folder/'tables.nm.json')
    assert set(symbols) == {'root', 'apply', 'one', 'two', 'three', 'four'}
    bench.without_start_hints(full, masked)
    rows = evidence(binary, masked)
    assert set(rows) == set(symbols.values()), (arch, rows, symbols)
    for name in ('one', 'two', 'three', 'four'):
        assert rows[symbols[name]] == 'pointer-table', (arch, name, rows)


def symbol_control():
    listing = """0000000000000100 (__TEXT,__text) non-external _local
0000000000000110 (__TEXT,__text) non-external _local
0000000000000110 (__TEXT,__text) non-external _alias
0000000000000120 (__TEXT,__text) non-external ltmp0
"""
    records = bench.address_reference(listing, 0x100)
    assert records == {'0': ['local'], '16': ['local', 'alias']}
    assert bench.discovery_addresses({'discovery_names_by_offset': records}) == {0: ['local'], 16: ['local', 'alias']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--headless', action='store_true')
    args = parser.parse_args()
    if shutil.disk_usage('/').free < 12 * 1024**3:
        parser.error('Requires 12 GiB free')
    with tempfile.TemporaryDirectory(prefix='discover-') as tmp:
        folder = Path(tmp)
        (folder / 'sample.c').write_text(SOURCE)
        symbol_control()
        for arch in bench.ARCHES:
            dispatch_tables(folder, args.binary, arch)
            controls(folder, args.binary, arch)
            switches(folder, args.binary, arch)
        (folder / 'leaves.c').write_text(LEAVES)
        cases = dict(make(folder, args.binary, arch, opt, args.baseline, unit)
                     for arch in bench.ARCHES for opt in bench.OPTS for unit in ('leaves', 'sample'))
        if args.headless:
            report = folder / 'reports'
            command = bench.ghidra_command(folder, list(cases), report)
            bench.execute(command, env=dict(os.environ, JAVA_HOME=str(bench.JAVA)), seconds=180)
            for file, truth in cases.items():
                lines = (report / file.name / 'starts.tsv').read_text().splitlines()
                hits, missing, extra = compare(truth, {int(row.split()[0], 16) for row in lines})
                print(file.stem, 'headless', hits, len(missing), len(extra))


if __name__ == '__main__':
    main()
