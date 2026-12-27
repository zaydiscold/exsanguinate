"""Compare native Ghidra import of the original XML and of its Exsanguinate round trip."""
from pathlib import Path
import subprocess
import sys
import tempfile
from export_xml_check import initialized_fixture, GHIDRA_SCRIPT


def inspect(work, path):
    result = subprocess.run(['analyzeHeadless', work, path.stem + 'Project', '-import', path,
                             '-max-cpu', '1', '-noanalysis', '-deleteProject', '-scriptPath', work,
                             '-postScript', 'ExportXmlCheck.java'], text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=120)
    marker = 'ExportXmlCheck.java> EXPORT_XML_CHECK_OK '
    records = [line.split(marker)[1].split(' (GhidraScript)')[0]
               for line in result.stdout.splitlines() if marker in line]
    if result.returncode or len(records) != 1:
        raise RuntimeError(result.stdout[-4000:])
    return records[0]


def check(binary, work):
    source, saved, output = [work / p for p in ('source.xml', 'session.json', 'exported.xml')]
    sidecar = work / 'source.bytes'
    sidecar.write_bytes(bytes(range(36)))
    source.write_text(initialized_fixture())
    saved.write_bytes(subprocess.check_output([binary, 'import-xml', source, sidecar]))
    bad = work / 'changed.bytes'
    bad.write_bytes(bytes(36))
    refusal = subprocess.run([binary, 'export-xml', saved, bad], capture_output=True)
    assert refusal.returncode and not refusal.stdout
    output.write_bytes(subprocess.check_output([binary, 'export-xml', saved, sidecar]))
    assert b'NAME="outer::actual_name"' in output.read_bytes()
    (work / 'ExportXmlCheck.java').write_text(GHIDRA_SCRIPT)
    original = inspect(work, source)
    after = inspect(work, output)
    assert original == after, (original, after)
    print('Ghidra verified both XML loads, 32 initialized bytes, disjoint body and permissions.', after)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='sang-export-') as folder:
        check(Path(sys.argv[1]).resolve(), Path(folder))
