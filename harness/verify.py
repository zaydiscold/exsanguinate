"""Run the Sanguinate regression suite and report coverage separately.

Pass --gd the prepared Ghidra C++ engine directory containing stock-judge.
The default suite uses installed Ghidra data files and offline Chromium.
Use --headless to include Java comparisons. No Blood rebuild is performed.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
GHIDRA = Path('/Applications/ghidra_12.0.3/Ghidra')
PROCESSORS = GHIDRA / 'Processors'
BUILD = ROOT / 'build'
SAMPLE = BUILD / 'sample'


def demo(binary):
    BUILD.mkdir(exist_ok=True)
    subprocess.run(['clang', '-arch', 'arm64', '-O2', '-fno-inline', '-fno-vectorize',
                    '-fno-slp-vectorize', HERE / 'samples/demo.c', '-o', SAMPLE], check=True)
    project = subprocess.check_output([binary, 'analyze', SAMPLE])
    if not json.loads(project)['functions']:
        raise ValueError('demo produced no functions')
    page = subprocess.check_output([binary, 'open', SAMPLE, PROCESSORS])
    if b'<!doctype html>' not in page.lower():
        raise ValueError('demo workbench did not produce HTML')
    (BUILD / 'demo.json').write_bytes(project)
    (BUILD / 'snapshot.json').write_bytes(subprocess.check_output([binary, 'snapshot', SAMPLE, PROCESSORS]))
    (BUILD / 'workbench.html').write_bytes(page)


def suite(gd, headless, extra):
    # project_check.py targets the retired bw CLI.
    for name in ('annotations_cases', 'project_command_check', 'project_diff_check',
                 'project_list_check', 'project_summary_check', 'desk_check',
                 'decompiler_image_check', 'decompiler_script_check', 'decompiler_match_check',
                 'decompiler_corpus_check', 'decompiler_native_check', 'dtprint_check',
                 'dtprint_proto_check', 'divopt_check', 'segment_check'):
        yield (name,)
    yield ('import_xml_check',)
    yield ('export_xml_check',)
    yield 'version_check', SAMPLE
    yield 'typeview_check', '--all', '--runtime'
    yield 'raw_check', PROCESSORS, '--all'
    yield 'project_graph_check', SAMPLE
    yield 'project_view_check', SAMPLE
    yield 'open_check', PROCESSORS, SAMPLE
    yield 'desk_runtime.mjs', SAMPLE, PROCESSORS
    yield 'packed_archives_check', GHIDRA
    yield 'dtm_check', '--all'
    yield 'behavior_check', gd
    yield 'catalog_check', gd / 'stock-judge', PROCESSORS
    yield 'stock_datatests', gd
    yield ('stripped_check', *(['--headless'] if headless else []))
    if headless:
        yield ('export_headless_check',)
        yield 'db_check', *extra
        for name in ('types_check', 'gzf_check', 'packed_check', 'annotations_check', 'scalar_compare'):
            yield (name,)


def run(binary, name, *args):
    print(f'▶ {name}', flush=True)
    if name.endswith('.mjs'):
        cmd = ['node', HERE / name]
    else:
        cmd = [sys.executable, '-B', HERE / (name + '.py')]
    subprocess.run([*cmd, binary, *args], cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--gd', required=True, type=Path)
    parser.add_argument('--headless', action='store_true', help='include Ghidra Java checks')
    parser.add_argument('--extra-gzf', nargs='+', action='extend', default=[], type=Path,
                        help='additional archives for the Java database comparison')
    args = parser.parse_args()
    if args.extra_gzf and not args.headless:
        parser.error('--extra-gzf requires --headless')
    binary = args.binary.resolve()
    gd = args.gd.resolve()
    extra = [p.resolve() for p in args.extra_gzf]
    for path in [binary, gd / 'stock-judge', gd / 'cpp/testfunction.cc', *extra]:
        if not path.is_file():
            parser.error(f'missing file {path}')
    for path in [PROCESSORS, gd / 'o', gd / 'datatests']:
        if not path.is_dir():
            parser.error(f'missing directory {path}')
    os.environ.pop('PYTHONOPTIMIZE', None)
    print('Preparing build/sample, build/demo.json and build/workbench.html', flush=True)
    demo(binary)
    checks = list(suite(gd, args.headless, extra))
    for check in checks:
        run(binary, *check)
    print(f'{len(checks)} regression checks passed. Java comparisons '
          + ('included.' if args.headless else 'skipped.'), flush=True)
    print('Coverage measurements (misses are reported separately from regressions)', flush=True)
    run(binary, 'decompiler_native_check', '--fixtures', gd / 'datatests')
    run(binary, 'stripped_variants', *(['--headless'] if args.headless else []))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f'Verification failed. {error}')
