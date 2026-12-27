"""Recompile and run the native C for the four local fixture sets on both Mac ABIs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
CLANG = '/opt/homebrew/opt/llvm/bin/clang'
TRIALS = 300
EXPECTED = 1072
SUMMARY = re.compile(r'^(\S+) functions (\d+) agree (\d+) differ (\d+) not compared (\d+) runs agreeing (\d+) ', re.M)


def check(binary, tmp):
    sdk = subprocess.check_output(['xcrun', '--show-sdk-path'], text=True).strip()
    for group in 'suvw':
        source = HERE / 'samples' / f'{group}.c'
        for arch in ('arm64', 'x86_64'):
            for opt in '012s':
                lib = tmp / f'{group}_{arch}_{opt}.dylib'
                subprocess.run([CLANG, '-isysroot', sdk, '-arch', arch, f'-O{opt}',
                                '-fno-vectorize', '-fno-slp-vectorize', '-dynamiclib',
                                source, '-o', lib], check=True)
                result = subprocess.check_output([sys.executable, '-I', HERE / 'roundtrip.py',
                                                  binary, source, lib, arch, str(TRIALS)],
                                                 text=True, timeout=180)
                print(result, end='', flush=True)
                summary = SUMMARY.search(result)
                if not summary or summary[1] != lib.name:
                    raise ValueError(f'No result for {lib.name}')
                total, passed, failed, missing, calls = map(int, summary.groups()[1:])
                if total != passed + failed + missing or not 0 < calls <= total * TRIALS:
                    raise ValueError(f'Inconsistent result for {lib.name}')
                yield dict(group=group, arch=arch, optimization='O' + opt, functions=total,
                           agree=passed, differ=failed, untested=missing, matching_calls=calls)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--json', type=Path)
    opts = parser.parse_args()
    binary = opts.binary.resolve()
    with TemporaryDirectory() as tmp:
        rows = list(check(binary, Path(tmp)))
    totals = {key: sum(row[key] for row in rows)
              for key in ('functions', 'agree', 'differ', 'untested', 'matching_calls')}
    totals['attempts'] = totals['functions'] * TRIALS
    print(totals)
    if opts.json:
        data = dict(executable_sha256=sha256(binary.read_bytes()).hexdigest(), trials=TRIALS,
                    totals=totals, libraries=rows)
        opts.json.write_text(json.dumps(data, indent=2) + '\n')
    if len(rows) != 32 or totals['functions'] != EXPECTED or totals['agree'] != EXPECTED:
        raise SystemExit('The full function matrix did not agree.')


if __name__ == '__main__':
    main()
