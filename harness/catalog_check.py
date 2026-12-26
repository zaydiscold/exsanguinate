"""Check all installed IDs, including aliases, against the stock C++ SLEIGH engine."""
import sys
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

def command(*args):
    return subprocess.run(args, capture_output=True, timeout=30, check=True).stdout

def definitions(root):
    result = {}
    for path in root.glob('*/data/languages/**/*.ldefs'):
        base = next(p for p in path.parents if p.name == 'languages')
        for x in ET.parse(path).findall('language'):
            id_ = x.attrib['id']
            if id_ in result:
                raise ValueError(f'Duplicate language {id_}')
            result[id_] = ('deprecated' if x.get('deprecated') == 'true' else 'current',
                           str(base / x.attrib['slafile']), str(base / x.attrib['processorspec']))
    return result

def check(sang, judge, root, sample):
    expected = definitions(root)
    rows = command(sang, 'languages', root).decode().splitlines()
    if not expected or rows != sorted('\t'.join([k,*v]) for k,v in expected.items()):
        raise ValueError('missing, duplicate or out-of-order processor definitions')
    comparisons = 0
    errors = []
    for id_, (_, sla, pspec) in sorted(expected.items()):
        sets = ET.parse(pspec).findall('context_data/context_set')
        for base in sorted({0, *(int(s.get('first','0'),0) for s in sets),
                            *(int(s.get('last','0'),0)+1 for s in sets if 'last' in s.attrib)}):
            context = [f"{e.attrib['name']}={e.attrib['val']}" for s in sets
                       if int(s.get('first','0'),0) <= base <= int(s.get('last','0xffffffffffffffff'),0)
                       for e in s.findall('set')]
            try:
                actual = command(sang,'listing',root,id_,sample,hex(base))
                ref = command(judge,sla,sample,str(base),'sweep',*context)
                if not actual or actual != ref:
                    errors.append((id_,base,'output differs'))
                else:
                    comparisons += 1
            except subprocess.CalledProcessError as e:
                errors.append((id_,base,e.returncode,e.stderr[:120]))
    print(f'{len(rows)} IDs, {sum(v[0]=="deprecated" for v in expected.values())} deprecated, '
          f'{comparisons} exact comparisons, {len(errors)} failures')
    if errors:
        raise SystemExit(str(errors[:15]))

if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        sample = Path(folder) / 'sample'
        sample.write_bytes(bytes.fromhex('48 89 d8 c3') + bytes(12))
        check(sys.argv[1],sys.argv[2],Path(sys.argv[3]),sample)
