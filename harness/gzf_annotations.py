"""Compare the native GZF reader to Ghidra records, then edit and round-trip PROGRAM XML."""
import argparse
import base64
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from slot import slot

HERE = Path(__file__).resolve().parent


def fixture(work):
    source = work / 'data.bin'
    source.write_bytes(bytes(range(64)))
    archive = work / 'annotated.gzf'
    oracle = work / 'records.tsv'
    command = [
        'analyzeHeadless', work, 'Seed', '-import', source, '-loader', 'BinaryLoader',
        '-processor', 'x86:LE:64:default', '-noanalysis', '-deleteProject',
        '-scriptPath', HERE / 'gzf_script', '-postScript', 'SangGzfAnnotations.java',
        archive, oracle,
    ]
    with slot('ghidra'):
        p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=180)
    if p.returncode or 'SangGzfAnnotations.java> SANG_GZF_ANNOTATED' not in p.stdout:
        raise SystemExit(f'Ghidra fixture failed\n{p.stdout[-3200:]}')
    return archive, oracle


def decode(value):
    return base64.b64decode(value, validate=True).decode('utf-8')


def rows(path):
    result = defaultdict(list)
    for line in path.read_text(encoding='utf-8').splitlines():
        kind, *fields = line.split('\t')
        result[kind].append(tuple(fields))
    return result


def ref_key(r):
    return (r['at'], r['to'], str(r['type_id']), str(r['operand']), r['source'],
            str(r['primary']).lower(), r.get('symbol_id', '-1'), r.get('offset', ''),
            str(r.get('shift', '')))


def bookmarks(project):
    return sorted((r['address'], r['type'], r['category'], r['description'])
                  for r in project['bookmarks'])


def ranges(project):
    return sorted((f['address'], f['name'], span['start'], span['end'])
                  for f in project['functions'] for span in f['ranges'])


def check_program(project, expected):
    meta = {decode(k): decode(v) for k, v in expected['metadata']}
    assert len(project['metadata']) == 18
    assert not {'Executable Location', 'FSRL'} & project['metadata'].keys()
    assert all(meta[k] == v for k, v in project['metadata'].items())
    assert project['format'] == meta['Executable Format']
    assert project['processor'] == meta['Processor']
    assert project['compiler_spec'] == meta['Compiler ID']
    assert next(m['comment'] for m in project['memory'] if m['name'] == 'extra') == 'uninitialized region'
    symbols = sorted((s['address'], s['name'], s['symbol_id'], s['source'],
                      str(s['primary']).lower(), str(s['pinned']).lower(), s['namespace'], s['type'])
                     for s in project['symbols'])
    assert symbols == sorted((a, decode(n), *fields, decode(path), scope)
                             for a, n, *fields, path, scope in expected['symbol'])
    assert bookmarks(project) == sorted((a, decode(t), decode(c), decode(d))
                                        for a, t, c, d in expected['bookmark'])
    assert ranges(project) == sorted((a, decode(n), start, end)
                                     for a, n, start, end in expected['range'])
    assert project['entry_points'] == [a for a, in expected['entry']] == [project['entry']]
    assert len(expected['external']) == 1
    source, op, library, label, addr, defined = expected['external'][0]
    assert project['external_libraries'] == [{'name': decode(library)}]
    external, = project['external_symbols']
    assert external['name'] == decode(label) and external['kind'] == 'function'
    assert external['library'] == decode(library) and int(external['library_address'], 16) == int(addr, 16)
    assert project['markup'] == [{
        'kind': 'ext_library_reference', 'address': source, 'operand_index': hex(int(op)),
        'lib_prog_name': decode(library), 'lib_label': decode(label), 'lib_addr': addr[2:],
        'user_defined': defined,
    }]
    assert project['omitted_non_memory_references'] == len(expected['omitted']) == 1
    refs = Counter(map(ref_key, project['references']))
    assert refs == Counter(expected['ref']) and len(refs) == 1711
    assert {r['kind'] for r in project['references']} == {'data', 'call', 'read', 'write'}
    for f in project['functions']:
        spans = [(int(s['start'], 16), int(s['end'], 16)) for s in f['ranges']]
        local = Counter(r for r in expected['ref'] if any(lo <= int(r[0], 16) < hi for lo, hi in spans))
        assert Counter(map(ref_key, f['references'])) == local
        assert int(f['end'], 16) == max(hi for _, hi in spans)
        assert f['complete'] is False and f['blocks'] == []
    assert sum(len(f['references']) for f in project['functions']) == 1710
    assert sorted((c['type'], c['text']) for c in project['comments']) == [('EOL', 'second'), ('PRE', 'first')]


def timed(command):
    if sys.platform == 'darwin':
        command = ['/usr/bin/time', '-l', *command]
    start = time.perf_counter()
    p = subprocess.run(command, capture_output=True, timeout=180)
    elapsed = time.perf_counter() - start
    if p.returncode:
        raise SystemExit((p.stdout + p.stderr)[-3200:].decode(errors='replace'))
    rss = next((f'{int(line.split()[0]):,} bytes peak RSS' for line in p.stderr.splitlines()
                if line.endswith(b'maximum resident set size')), 'RSS unavailable')
    return p.stdout, f'{elapsed:.4f} s, {rss}'


def reopen(binary, work, archive):
    """Independently reopen the same packed program with Ghidra's GzfLoader."""
    saved = work / 'reopened.tsv'
    with slot('ghidra'):
        log, headless = timed([
            'analyzeHeadless', work, 'Reopen', '-import', archive, '-loader', 'GzfLoader',
            '-noanalysis', '-deleteProject', '-scriptPath', HERE / 'gzf_script',
            '-postScript', 'SangGzfAnnotations.java', saved,
        ])
    if b'GZF_REOPENED' not in log:
        raise SystemExit(log[-3200:].decode(errors='replace'))
    output, native = timed([binary, 'import-gzf', archive])
    check_program(json.loads(output), rows(saved))
    print(f'Ghidra reopened the same {archive.stat().st_size:,}-byte archive. '
          f'Headless project plus TSV took {headless}. Native JSON took {native}. '
          'These whole-process costs include different startup and output work.')


def check(binary, work, archive, oracle):
    def run(*args):
        return subprocess.check_output([binary, *args], timeout=30)

    expected = rows(oracle)
    for command in ('program', 'import-gzf'):
        project = json.loads(run(command, archive))
        check_program(project, expected)
        provider = expected['provider'][0][0]
        assert project['language'] == (provider if command == 'import-gzf' else provider.rsplit(':', 1)[0])

    next(f for f in project['functions'] if f['name'] == 'middle')['name'] = 'edited'
    project['bookmarks'][0]['description'] = 'edited & reviewed'
    edited = work / 'project.json'
    edited.write_text(json.dumps(project), encoding='utf-8')
    assert b'edited' in run('workbench', edited)
    xml = work / 'edited.xml'
    xml.write_bytes(run('export-xml', edited))
    restored = json.loads(run('import-xml', xml))
    for key in ('language', 'format', 'entry_points', 'markup', 'external_libraries'):
        assert restored[key] == project[key]
    assert bookmarks(restored) == bookmarks(project)
    assert ranges(restored) == ranges(project)

    def labels(p):
        return sorted((s['address'], s['name'], s['source'], s['primary'], s['namespace'], s['type'])
                      for s in p['labels'])

    def xml_ref(r):
        return (r['at'], r['to'], int(r.get('operand_index', '-1'), 0), r['primary'] == 'y',
                r['user_defined'] == 'y', int(r.get('base_address', r['to']), 16))

    def archive_ref(r):
        return (r['at'], r['to'], r['operand'], r['primary'], r['source'] == 'USER_DEFINED',
                int(r['to'], 16) - int(r.get('offset', '0')))

    assert labels(restored) == labels(project)
    assert (Counter(map(xml_ref, restored['references'])) ==
            Counter(map(archive_ref, project['references'])))
    assert sorted((c['address'], c['text']) for c in restored['comments']) == sorted(
        (c['address'], c['text']) for c in project['comments'])
    print('GZF matched 18 metadata fields, 5 symbols, 4 bookmarks, 3 ranges, 1 entry and '
          '1711 memory references plus one external link. One register reference counted separately. '
          'Edited XML retained endpoints, operands, flags, offset base, external link, labels, bookmarks and ranges.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sang', type=Path)
    parser.add_argument('--reopen', action='store_true', help='also reopen the GZF in a fresh Ghidra project')
    args = parser.parse_args()
    build = HERE.parent / 'build'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build, prefix='gzf-records-') as folder:
        work = Path(folder)
        archive, oracle = fixture(work)
        check(args.sang.resolve(), work, archive, oracle)
        if args.reopen:
            reopen(args.sang.resolve(), work, archive)
