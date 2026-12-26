"""Replay Ghidra's real decompiler output through the Blood expectation checker.

Only the C++ test driver gains extra I/O. All decompiler objects stay unmodified.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

def capture(gd, root, dest):
    source = (gd/'cpp/testfunction.cc').read_text()
    edits = [
        ('string result = bulkout.str();', '''
  string result = bulkout.str();
  std::string leaf = fileName.substr(fileName.find_last_of("/")+1);
  std::ofstream(leaf+".text",std::ios::binary) << result;'''),
        ('if ((*iter).endTest()) {', '''
    std::string leaf = fileName.substr(fileName.find_last_of("/")+1);
    std::ofstream(leaf+".expected",std::ios::app) << ((*iter).endTest() ? "pass" : "mismatch") << "\\n";
    if ((*iter).endTest()) {''')]
    for anchor, extra in edits:
        if source.count(anchor) != 1:
            raise ValueError('unexpected driver version')
        source = source.replace(anchor, extra)
    driver = dest/'capture.cc'
    driver.write_text('#include <fstream>\n'+source)
    objects = sorted(p for p in (gd/'o').glob('*.o') if p.name != 'testfunction.cc.o')
    exe = dest/'capture'
    subprocess.run(['clang++','-O2','-arch','arm64','-std=c++11','-w','-D__TERMINAL__',
                    '-I',gd/'cpp',driver,*objects,'-lz','-o',exe],check=True,timeout=120)
    result = subprocess.run([exe,'-sleighpath',root,'-path',gd/'datatests','datatests'],
                            cwd=dest,capture_output=True,text=True,timeout=120)
    if result.returncode < 0 or not list(dest.glob('*.expected')):
        raise RuntimeError(result.stdout[-1200:] + result.stderr[-500:])
    print(result.stdout.strip().splitlines()[-6:])

def replay(sang, gd, dest):
    counts = {k:0 for k in ('pass','mismatch')}
    missing = []
    errors = []
    fixtures = sorted((gd/'datatests').glob('*.xml'))
    for fixture in fixtures:
        expected = dest/(fixture.name+'.expected')
        if not expected.exists():
            missing.append(fixture.name)
            continue
        labels = expected.read_text().splitlines()
        if len(labels) != len(ET.parse(fixture).findall('stringmatch')):
            raise ValueError(f'incomplete reference for {fixture.name}')
        r = subprocess.run([sang,'datatest','check',fixture,dest/(fixture.name+'.text')],
                           capture_output=True,timeout=30)
        if r.returncode not in (0,1) or not r.stdout:
            errors.append((fixture.name,r.returncode,r.stderr[:150],r.stdout[:100]))
            continue
        checks = json.loads(r.stdout)['checks']
        got = [c['status'] for c in checks]
        if got != labels or r.returncode != int('mismatch' in labels):
            errors.append((fixture.name, labels, got))
        for label in labels:
            counts[label] += 1
    print('Reference verdicts', counts, 'missing', missing, 'files differing',len(errors))
    if errors or sum(counts.values()) != 597 or missing != ['skipnext2.xml']:
        raise SystemExit(str(errors[:5]) or 'unexpected reference coverage')

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('sang', type=Path)
    p.add_argument('gd', type=Path)
    p.add_argument('--root',type=Path,default=Path('/Applications/ghidra_12.0.3'))
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix='sang-capture-') as d:
        capture(args.gd.resolve(),args.root.resolve(),Path(d))
        replay(args.sang.resolve(),args.gd.resolve(),Path(d))
