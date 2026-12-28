"""Run the Exsanguinate regression suite and report coverage separately.

Pass --gd the prepared Ghidra C++ engine directory containing stock-judge.
The default suite uses installed Ghidra data files and offline Chromium.
Use --headless to include Java comparisons. No Blood rebuild is performed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import os
from pathlib import Path
import subprocess
import sys

from slot import slot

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
                 'dtprint_proto_check', 'divopt_check', 'return_check', 'segment_check'):
        yield (name,)
    yield ('import_xml_check',)
    yield ('export_xml_check',)
    yield 'version_check', SAMPLE
    yield 'compare_view.mjs', SAMPLE
    yield ('transfer_check',)
    yield ('review_merge_check',)
    yield ('report_check',)
    yield ('report_print.mjs',)
    yield ('coff_check',)
    yield ('library_check',)
    yield ('pdb_check',)
    if headless:
        yield ('trace_check',)
    yield ('prototype_edit_check', *(['--ghidra'] if headless else []))
    if headless:
        yield ('gdt_edit_check',)
    yield 'languages_check', PROCESSORS
    yield ('jvm_check',)
    for name in ('native_fields_check', 'native_flow_check', 'dtprint_enum_check'):
        yield name, '--fixtures', gd / 'datatests'
    yield ('desk_types.mjs', *([GHIDRA.parent] if headless else []))
    yield ('demangle_check',)
    yield ('cparse_bits_check',)
    yield ('history_check',)
    yield ('script_project_check',)
    yield ('batch_script_check',)
    yield 'project_bundle_check', '--processors', PROCESSORS
    yield ('timeline_check.mjs',)
    yield ('history_view.mjs',)
    yield ('docs_check',)
    yield ('cparse_layout_check', *(['--headless'] if headless else []))
    yield ('load_projects_check', *extra)
    yield ('diff_sets_check', *(['--ghidra', GHIDRA.parent] if headless else []))
    yield ('program_diff_check', *(['--ghidra', GHIDRA.parent] if headless else []))
    yield ('project_workflow',)
    yield ('tree_edit_check', '--workbench',
           *(['--headless', GHIDRA.parent / 'support/analyzeHeadless'] if headless else []))
    for name in ('markup_table_check', 'property_edit_check', 'hex_export_check'):
        yield (name, *(['--ghidra'] if headless else []))
    yield ('type_diff_check', *([] if headless else ['--installed-only']))
    yield ('build_check',)
    yield ('graphio_check', *(['--ghidra', GHIDRA] if headless else []))
    yield ('sourcemap_check',)
    yield ('symmap_check', *(['--ghidra'] if headless else []))
    yield ('hexfile_check', *(['--ghidra'] if headless else []))
    yield ('batch_check', PROCESSORS, *(['--headless'] if headless else []))
    yield ('cheader_check', *(['--all'] if headless else []))
    yield ('cparse_check', *(['--headless', '--bulk'] if headless else []))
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
        yield ('archive_check',)
        yield ('desk_headless', SAMPLE, '--tree')
        yield ('export_xml_ghidra',)
        yield ('gzf_annotations', '--reopen')
        yield ('gzf_write_check',)
        yield ('gzf_edit_check',)
        yield ('export_headless_check',)
        yield ('xml_records_check',)
        yield 'db_check', *extra
        for name in ('types_check', 'gzf_check', 'packed_check', 'annotations_check', 'scalar_compare'):
            yield (name,)


def run(binary, name, *args, capture=False):
    if not capture:
        print(f'▶ {name}', flush=True)
    if name.endswith('.mjs'):
        cmd = ['node', HERE / name]
    elif name == 'docs_check':
        cmd = [sys.executable, '-B', HERE / 'docs_check.py', '--binary']
    elif name == 'graphio_check':
        cmd = ['uv', 'run', '--no-project', '--with', 'networkx', '--with', 'pydot',
               'python', '-B', HERE / 'graphio_check.py']
    else:
        cmd = [sys.executable, '-B', HERE / (name + '.py')]
    legacy_java = name in {'export_headless_check', 'db_check', 'types_check', 'gzf_check',
                           'packed_check', 'annotations_check', 'scalar_compare'}
    legacy_java |= name in {'stripped_check', 'stripped_variants'} and '--headless' in args
    external = 'ghidra' if legacy_java else 'chromium' if name.endswith('.mjs') else None
    with slot(external) if external else nullcontext():
        output = dict(stdout=subprocess.PIPE, stderr=subprocess.STDOUT) if capture else {}
        return subprocess.run([*cmd, binary, *args], cwd=ROOT, check=not capture, **output)


def regressions(binary, checks, jobs):
    if jobs == 1:
        for check in checks:
            run(binary, *check)
        return
    # Each check runs in its own process. Keep logs in suite order for comparisons.
    failures = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = [(check[0], pool.submit(run, binary, *check, capture=True)) for check in checks]
        for name, future in pending:
            print(f'▶ {name}', flush=True)
            result = future.result()
            sys.stdout.buffer.write(result.stdout)
            sys.stdout.buffer.flush()
            if result.returncode:
                failures.append(f'{name} ({result.returncode})')
    if failures:
        raise ValueError('Failed checks: ' + ', '.join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--gd', required=True, type=Path)
    parser.add_argument('--headless', action='store_true', help='include Ghidra Java checks')
    parser.add_argument('--jobs', type=int, default=1, choices=range(1, 5),
                        help='parallel regression processes, with the same shared Java slot limit')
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
    if args.headless:
        # Keep child scripts using PATH on the same release as the data and C++ reference.
        support = GHIDRA.parent / 'support'
        if not (support / 'analyzeHeadless').is_file():
            parser.error(f'missing baseline headless launcher in {support}')
        os.environ['PATH'] = os.pathsep.join((str(support), os.environ.get('PATH', '')))
    print('Preparing build/sample, build/demo.json and build/workbench.html', flush=True)
    demo(binary)
    checks = list(suite(gd, args.headless, extra))
    regressions(binary, checks, args.jobs)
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
