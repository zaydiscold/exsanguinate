"""Check a self-contained report against both the analysis and an edited fixture."""
import argparse
import base64
from html.parser import HTMLParser
import json
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.links, self.graphs, self.text = [], [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        assert tag not in {'script','object','iframe','link'}
        if 'id' in a:
            self.ids.append(a['id'])
        if tag == 'a':
            assert a['href'].startswith('#')
            self.links.append(a['href'][1:])
        if tag == 'img':
            header, payload = a['src'].split(',', 1)
            assert header == 'data:image/svg+xml;base64'
            self.graphs.append(ET.fromstring(base64.b64decode(payload, validate=True)))

    def handle_data(self, text):
        self.text.append(text)

def check(sang, fixture):
    raw = subprocess.check_output([sang, 'analyze', fixture],timeout=30)
    project = json.loads(raw)
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/'project.json'
        def render(fail=False):
            path.write_text(json.dumps(project))
            p = subprocess.run([sang,'view',path], capture_output=True,timeout=20)
            if fail:
                assert p.returncode == 1 and not p.stdout, p.stderr
                return
            assert p.returncode == 0, p.stderr
            page = Page()
            page.feed(p.stdout.decode())
            page.close()
            assert len(page.ids) == len(set(page.ids))
            assert set(page.links) <= set(page.ids)
            assert len(page.graphs) == sum(bool(f.get('blocks')) for f in project['functions'])
            return page
        page = render()
        print(len(page.graphs),'embedded graphs,',len(page.links),'valid local links')
        first, second = project['functions'][:2]
        first['name'] = '</title><script>unsupported</script>'
        first['c'] = 'if (x < y && z > 4) return 2;'
        first['references'] = [dict(at=first['address'],kind='call',to=second['address'])]
        first['complete'] = False
        first['why_not'] = 'incomplete <branch>'
        page = render()
        visible = ''.join(page.text)
        assert first['name'] in visible and first['c'] in visible and first['why_not'] in visible
        refs = sum(r['to'] == second['address'] for f in project['functions']
                   for r in f.get('references', []))
        assert refs >= 1 and page.links.count('f1') == 1 + refs
        second['address'] = first['address']
        render(fail=True)
        print('Display text, cross references, incomplete status and duplicate function checks passed')

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('sang')
    p.add_argument('fixture')
    args=p.parse_args()
    check(args.sang,args.fixture)
