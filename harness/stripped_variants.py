"""Measure stripped ELF function starts against linked STT_FUNC symbols. Prints JSON Lines."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


# Keep function boundaries, but allow normal frame omission and tail-call optimization.
SOURCE = """
typedef unsigned U;
#define FN __attribute__((noinline, used)) U
volatile U samples[8] = {2, 3, 5, 7, 11, 13, 17, 19};
volatile U result;

FN bump(U n) { return n + 3; }
FN clamp(U n) { return n > 200 ? 200 : n; }
FN sum(U n) {
    U total = 0;
    for (U i = 0; i < (n & 7); ++i) total += samples[i];
    return total;
}
FN mean(U n) { return sum(n) / (1 + (n & 7)); }
FN adjust(U n) { return n & 1 ? clamp(n) : bump(n); }
FN wrapper(U n) { return adjust(n + 1); }
FN classify(U n) {
    switch (n & 7) {
    case 0: return sum(n);
    case 1: return mean(n);
    case 2: return adjust(n);
    case 3: return clamp(n);
    case 4: return bump(n);
    default: return n;
    }
}
FN scale(U n) { return 9 * n; }
U (*volatile callback)(U) = scale;
FN apply(U n) { return callback(n) + 2; }
FN record(U n) {
    volatile U slots[16];
    slots[n & 15] = n;
    return apply(slots[n & 15]) + wrapper(n);
}
FN disconnected(U n) { return 7 * n + 1; }
FN _start(void) {
    U n = samples[0];
    result = classify(n) + record(n) + mean(n);
    return result;
}
"""


def tool(name):
    return shutil.which(name) or str(Path('/opt/homebrew/opt/llvm/bin') / name)


def run(*cmd):
    return subprocess.check_output(cmd, text=True, timeout=30)


def functions(path):
    symbols = {}
    for line in run(tool('llvm-readelf'), '--symbols', '--wide', path).splitlines():
        cols = line.split()
        if len(cols) >= 8 and cols[3] == 'FUNC' and cols[6] != 'UND':
            symbols.setdefault(int(cols[1], 16), []).append(cols[7])
    return symbols


def text_hash(path):
    dump = path.with_suffix('.text')
    run(tool('llvm-objcopy'), '--dump-section', f'.text={dump}', path, path.with_suffix('.copy'))
    return sha256(dump.read_bytes()).hexdigest()


def ghidra_starts(folder, stripped, truth):
    listing = folder / 'starts.txt'
    scripts = Path(__file__).resolve().parent / 'ghidra'
    job = subprocess.run([
        'analyzeHeadless', folder, 'variants', '-import', stripped, '-max-cpu', '1',
        '-scriptPath', scripts, '-postScript', 'SangFunctionStarts.java', listing,
        '-deleteProject',
    ], text=True, capture_output=True, timeout=120)
    if job.returncode or not listing.exists():
        raise RuntimeError((job.stdout + job.stderr)[-2000:])
    found = {int(line, 16) for line in listing.read_text().splitlines()}
    hits = truth.keys() & found
    return dict(matched=len(hits), matches={hex(k): truth[k] for k in sorted(hits)},
                missed={hex(k): truth[k] for k in sorted(truth.keys() - found)},
                extra=[hex(k) for k in sorted(found - truth.keys())])


def measure(binary, folder, arch, opt, headless):
    src, obj, full, stripped = (folder / ('fixture.' + s) for s in ['c', 'o', 'full', 'elf'])
    src.write_text(SOURCE)
    run('clang', '-target', arch + '-linux-gnu', '-std=c11', '-ffreestanding',
        '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-fno-unwind-tables',
        '-' + opt, '-c', src, '-o', obj)
    run('ld.lld', '-static', '-e', '_start', '-o', full, obj)
    truth = functions(full)
    names = {line.split('(')[0][3:] for line in SOURCE.splitlines() if line.startswith('FN ')}
    assert names <= {name for group in truth.values() for name in group}, truth
    run(tool('llvm-strip'), '--strip-all', '-o', stripped, full)
    digest = text_hash(full)
    assert digest == text_hash(stripped) and not functions(stripped)
    rows = json.loads(run(binary, 'analyze', stripped))['functions']
    evidence = {int(f['address'], 16): f['start_evidence'] for f in rows}
    assert len(evidence) == len(rows), 'duplicate starts'
    hit = truth.keys() & evidence.keys()
    missed = truth.keys() - evidence.keys()
    extra = evidence.keys() - truth.keys()
    result = dict(arch=arch, opt=opt, text_sha256=digest, truth=len(truth), matched=len(hit),
                missed={hex(k): truth[k] for k in sorted(missed)},
                extra={hex(k): evidence[k] for k in sorted(extra)},
                matched_evidence=Counter(evidence[k] for k in hit),
                matches={hex(k): [truth[k], evidence[k]] for k in sorted(hit)})
    if headless:
        result['ghidra'] = ghidra_starts(folder, stripped, truth)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--headless', action='store_true', help='Also run Ghidra sequentially on each stripped ELF')
    args = parser.parse_args()
    binary = args.binary.resolve()
    print(json.dumps(dict(clang=run('clang', '--version').splitlines()[0],
                          linker=run('ld.lld', '--version').strip(),
                          binary_sha256=sha256(binary.read_bytes()).hexdigest())))
    totals, gh_totals = Counter(), Counter()
    for arch in ['x86_64', 'aarch64']:
        for opt in ['O0', 'O2', 'Os']:
            with tempfile.TemporaryDirectory(prefix='sanguinate-variants-') as tmp:
                result = measure(binary, Path(tmp), arch, opt, args.headless)
            print(json.dumps(result, sort_keys=True))
            totals.update(truth=result['truth'], matched=result['matched'],
                          missed=len(result['missed']), extra=len(result['extra']))
            if args.headless:
                gh = result['ghidra']
                gh_totals.update(truth=result['truth'], matched=gh['matched'],
                                 missed=len(gh['missed']), extra=len(gh['extra']))
    summary = dict(total=totals)
    if args.headless:
        summary['ghidra_total'] = gh_totals
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
