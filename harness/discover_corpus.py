"""Build independent development and blind libraries for the start-address judge."""
import argparse
from collections import Counter
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import heldout_check as bench

SOURCES = {
    'blind': [
        ('https://www.lua.org/ftp/lua-5.4.7.tar.gz', '9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30'),
        ('https://codeload.github.com/DaveGamble/cJSON/tar.gz/refs/tags/v1.7.18', '3aa806844a03442c00769b83e99970be70fbef03735ff898f4811dd03b9f5ee5'),
    ],
    'development': [
        ('https://codeload.github.com/google/brotli/tar.gz/refs/tags/v1.1.0', 'e720a6ca29428b803f4ad165371771f5398faba397edf6778837a18599ea13ff'),
        ('https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip', '77823cb110929c2bcb0f5d48e4833b5c59a8a6e40cdea3936b99e199dbbe5784'),
        ('https://sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz', 'ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269'),
        ('https://codeload.github.com/JuliaStrings/utf8proc/tar.gz/refs/tags/v2.9.0', '18c1626e9fc5a2e192311e36b3010bfc698078f692888940f1fa150547abb0c1'),
        ('https://codeload.github.com/picolibc/picolibc/tar.gz/refs/tags/1.8.8', 'b7acd0094b3c2c265e0f41bfa9d29ab85a47e1a02d65cf4929b1886158e8c261'),
    ],
}


def space():
    if shutil.disk_usage('/').free < 12 * 1024**3:
        raise SystemExit('Requires 12 GiB free')


def sources(root, group):
    for url, digest in SOURCES[group]:
        archive = root / url.split('/')[-1]
        if not archive.exists():
            urllib.request.urlretrieve(url, archive)
        if bench.digest(archive) != digest:
            raise ValueError(url)
        if archive.suffix == '.zip':
            with zipfile.ZipFile(archive) as z:
                z.extractall(root)
        else:
            with tarfile.open(archive) as t:
                t.extractall(root, filter='data')
    if group == 'blind':
        return sorted(p for p in (root/'lua-5.4.7/src').glob('*.c')
                      if p.stem not in ('lua', 'luac')) + [root/'cJSON-1.7.18/cJSON.c']
    libc = root / 'picolibc-1.8.8/newlib/libc'
    wide = 'wcscat wcschr wcscmp wcscpy wcscspn wcslen wcsncat wcsncmp wcsncpy wcspbrk wcsrchr wcsspn wcsstr wmemchr wmemcmp wmemcpy wmemmove wmemset'
    bz = 'blocksort huffman crctable randtable compress decompress bzlib'
    return ([root / 'sqlite-amalgamation-3460100/sqlite3.c', root / 'utf8proc-2.9.0/utf8proc.c'] +
            [root / 'bzip2-1.0.8' / (s+'.c') for s in bz.split()] +
            [libc / 'string' / (s+'.c') for s in wide.split()] + [libc / 'search/qsort.c'] +
            sorted(p for d in ('common', 'enc', 'dec') for p in (root/'brotli-1.1.0/c'/d).glob('*.c')))


def build(folder, files, arch, opt):
    space()
    run = folder / f'{arch}-{opt}'
    run.mkdir(exist_ok=True)
    full = run / 'noexport.dylib'
    stripped = run / 'stripped.dylib'
    flags = []
    if folder.name == 'development':
        flags = ['-DSQLITE_ENABLE_FTS5', '-DSQLITE_ENABLE_RTREE', '-DSQLITE_ENABLE_GEOPOLY',
                 '-DSQLITE_ENABLE_DBSTAT_VTAB', '-I'+str(folder.parent/'brotli-1.1.0/c/include')]
    subprocess.run([bench.CLANG, *flags, '-arch', arch, '-'+opt, '-std=gnu11', '-fno-builtin',
                    '-dynamiclib', '-Wl,-no_exported_symbols', *files, '-o', full], check=True)
    subprocess.run([bench.LLVM/'llvm-strip', '--strip-all', '-o', stripped, full], check=True)
    base, code = bench.macho_text(full)
    if (base, code) != bench.macho_text(stripped) or bench.text_symbols(stripped, run/'stripped.json'):
        raise ValueError('Stripping changed text or retained symbols')
    symbols = bench.text_symbols(full, run/'symbols.json')
    bench.write_truth(run, symbols, base, code, base, code, symbols)
    print(run.name, len(set(symbols.values())), flush=True)


def freeze(folder, group, files):
    manifest = folder / 'manifest.json'
    if manifest.exists():
        raise ValueError('Choose a fresh directory')
    counts, hashes = {}, {}
    for arch in bench.ARCHES:
        for opt in bench.OPTS:
            run = folder / f'{arch}-{opt}'
            truth = bench.load(run/'truth.json')['discovery_symbols_by_text_offset']
            counts[run.name] = len(set(truth.values()))
            for name in ('truth.json', 'stripped-text.bin', 'stripped.dylib'):
                hashes[f'{run.name}/{name}'] = bench.digest(run/name)
    assert min(counts.values()) >= (300 if group == 'blind' else 2000)
    bench.dump(manifest, dict(sources=SOURCES[group], files=[str(f.relative_to(folder.parent)) for f in files],
                              counts=counts, sha256=hashes, compiler=subprocess.check_output(
                                  [bench.CLANG, '--version'], text=True).splitlines()[0]))
    print(bench.digest(manifest), counts, flush=True)


def score(run, stdout, ghidra):
    truth = bench.load(run/'truth.json')
    base = truth['stripped_text_base']
    size = (run/'stripped-text.bin').stat().st_size
    expected = set(truth['discovery_symbols_by_text_offset'].values())
    hits, extras = Counter(), Counter()
    found = set()
    for line in stdout.splitlines():
        addr = int(line.split()[0], 16) - base
        if not 0 <= addr < size:
            continue
        if addr in found:
            raise ValueError('Duplicate start')
        found.add(addr)
        _, reason = line.rsplit('\t', 1)
        (hits if addr in expected else extras)[reason] += 1
    other = {int(line.split()[0], 16) for line in ghidra.read_text().splitlines()}
    return dict(hits=dict(hits), extras=dict(extras), misses=len(expected-found),
                ghidra=[len(expected & other), len(expected-other), len(other-expected)])


def measure(src, out, binary, digest):
    """Use the same no-hints phase, asking for evidence in the same native pass."""
    if bench.digest(binary) != digest:
        raise ValueError('Candidate hash mismatch')
    manifest = bench.load(src/'manifest.json')
    out.mkdir(parents=True, exist_ok=False)
    shutil.copy2(src/'manifest.json', out/'manifest.json')
    shutil.copy2(binary, out/'exsanguinate')
    configs = [f'{a}-{o}' for a in bench.ARCHES for o in bench.OPTS]
    for name in configs:
        (out/name).mkdir()
        for part in ('stripped.dylib', 'stripped-text.bin', 'truth.json'):
            path = out/name/part
            shutil.copy2(src/name/part, path)
            if 'sha256' in manifest and bench.digest(path) != manifest['sha256'][f'{name}/{part}']:
                raise ValueError(f'Frozen input mismatch in {name}/{part}')
        if bench.digest(out/name/'stripped-text.bin') != bench.load(out/name/'truth.json')['stripped_text_sha256']:
            raise ValueError('Reference text mismatch')
    execute = bench.execute

    def tagged(cmd, *args, **kwargs):
        space()
        if cmd[1] == 'functions':
            cmd = [*cmd, '--evidence']
        return execute(cmd, *args, **kwargs)

    bench.BW_HASH = digest
    bench.execute = tagged
    sys.argv = ['heldout_check.py', 'no-hints', '--folder', str(out), '--jobs', '1']
    bench.main()
    report = out/'no-hints'
    summary = bench.load(report/'summary.json')
    evidence = {}
    for name in configs:
        log = bench.load(report/f'{name}.native.json')
        row = score(out/name, log['stdout'], report/'ghidra'/f'{name}.dylib/starts.tsv')
        official = summary[name]
        for key in ('hits', 'extras'):
            assert sum(row[key].values()) == official['exsanguinate'][key]
        assert row['misses'] == official['exsanguinate']['misses']
        assert row['ghidra'] == [official['ghidra'][k] for k in ('hits', 'misses', 'extras')]
        evidence[name] = row
    bench.dump(report/'evidence.json', evidence)


def main():
    if sys.argv[1:2] == ['measure']:
        p = argparse.ArgumentParser(description=measure.__doc__)
        p.add_argument('src', type=Path)
        p.add_argument('out', type=Path)
        p.add_argument('binary', type=Path)
        p.add_argument('digest')
        args = p.parse_args(sys.argv[2:])
        space()
        measure(args.src, args.out, args.binary, args.digest)
        return
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('root', type=Path)
    p.add_argument('group', choices=SOURCES)
    p.add_argument('--arch', choices=bench.ARCHES)
    p.add_argument('--opt', choices=bench.OPTS)
    p.add_argument('--freeze', action='store_true')
    args = p.parse_args()
    space()
    folder = args.root / args.group
    folder.mkdir(parents=True, exist_ok=True)
    if (folder/'manifest.json').exists():
        p.error('Frozen inputs must stay unchanged')
    files = sources(args.root, args.group)
    for arch in bench.ARCHES:
        for opt in bench.OPTS:
            if args.arch in (None, arch) and args.opt in (None, opt):
                build(folder, files, arch, opt)
    if args.freeze:
        freeze(folder, args.group, files)


if __name__ == '__main__':
    main()
