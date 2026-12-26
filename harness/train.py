"""Collect PGO profiles with a scalar program disjoint from the timing fixture."""
from pathlib import Path
import subprocess
import sys


def inputs(folder):
    folder.mkdir(parents=True, exist_ok=True)
    src = Path(__file__).resolve().parent / 'samples/scalar.c'
    for arch, language in [('arm64', 'AARCH64:LE:64:v8A'), ('x86_64', 'x86:LE:64:default')]:
        image = folder / (arch + '.dylib')
        snippet = folder / (arch + '.bin')
        subprocess.run(['clang', '-arch', arch, '-O2', '-dynamiclib', src, '-o', image], check=True)
        subprocess.run(['/opt/homebrew/opt/llvm/bin/llvm-objcopy', '--dump-section',
                        f'__TEXT,__text={snippet}', image], check=True)
        snippet.write_bytes(snippet.read_bytes() * 512)
        yield language, image, snippet


def train(exe, folder, processors):
    for language, image, snippet in inputs(folder):
        for cmd in [['listing', processors, language, snippet, '4096'],
                    ['open', image, processors], ['analyze', image]]:
            subprocess.run([exe, *cmd], check=True, timeout=90, stdout=subprocess.DEVNULL)
    profiles = sorted(folder.glob('*.profraw'))
    if not profiles:
        raise SystemExit('No profiles were generated')
    merged = folder / 'merged.profdata'
    subprocess.run(['xcrun', 'llvm-profdata', 'merge', *profiles, '-o', merged],
                   check=True, timeout=90)
    return merged


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--inputs':
        for language, _, code in inputs(Path(sys.argv[2])):
            print(language, code)
    elif len(sys.argv) == 4:
        print(train(*map(Path, sys.argv[1:])))
    else:
        raise SystemExit("train.py --inputs DIR or train.py INSTRUMENTED DIR PROCESSORS")
