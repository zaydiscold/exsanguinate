"""Run with no arguments for source JS, or pass the sanguinate binary to check emitted HTML too."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
literal = "</script><img src=x onerror=bad()> λ"
fixture = dict(bloodwork_project=1, format="Synthetic", processor="test", entry="0x10",
               strings=[], regions=[], instructions_truncated=True, instruction_decode_failures=2, instructions=[
    dict(address="0x14", length=4, text="ret", pcode=[]),
    dict(address="0x10", length=4, text=literal, pcode=["COPY", literal]),
    dict(address="0x20", length=4, text="outside function", pcode=[])], functions=[
    {"name": literal, "address": "0x10", "named_by_file": False, "import": False,
     "complete": True, "c": literal, "blocks": [{"start": "0x10", "end": "0x20", "next": []}],
     "references": [{"at": "0x11", "to": "0x20", "kind": "call"}]},
    {"name": "write", "address": "0x20", "import": True, "named_by_file": True}])
data = json.dumps(fixture, ensure_ascii=False).encode()
payload = base64.b64encode(data).decode()


def fragment(file, name):
    source = (root / 'source/apps/sang' / ('desk_' + file + '.blood')).read_text()
    body = source.split('fn desk_' + name + '(', 1)[1].split('\n}', 1)[0]
    return ''.join(json.loads(x) for x in re.findall(r'out\.push_str\((.*)\)', body))


script = fragment('shell', 'core') + fragment('editor', 'editor') + fragment('search', 'search') + '\n' + fragment('program', 'program') + '\nstartDesk();'
shell = fragment('shell', 'shell')
if len(sys.argv) > 1:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'project.json'
        path.write_bytes(data)
        cmd = [sys.argv[1], 'workbench', str(path)]
        html = subprocess.check_output(cmd).decode()
        assert literal not in html and payload in html and html.count('<script>') == 1
        assert "default-src 'none'" in html and "script-src 'sha256-" in html
        emitted = html.split('<script>')[1].split('</script>')[0]
        assert emitted == script and shell in html
        assert base64.b64encode(hashlib.sha256(emitted.encode()).digest()).decode() in html
        bad_rows = [None, {}] + [[dict(fixture['instructions'][0], **change)] for change in
                                [dict(address="foo"), dict(length=0), dict(text=None),
                                 dict(pcode="COPY"), dict(pcode=[0])]]
        bad_data = [json.dumps(dict(fixture, instructions=rows)).encode() for rows in bad_rows]
        for invalid in [*bad_data, b'{}', b'{', data.replace(b'0x20', b'0x10'), b' ' * 16777217]:
            path.write_bytes(invalid)
            result = subprocess.run(cmd, capture_output=True)
            assert result.returncode != 0 and not result.stdout
assert '</script' not in script.lower() and 'innerHTML' not in script
ids = re.findall(r'id="([^"]+)"', shell) + ['payload']
prelude = """
const assert=require('node:assert/strict');
class Element {
  constructor(tag){this.tag=tag;this.style={};this.value='';this.children=[];}
  set textContent(s){this.valueText=s;this.children=[];}
  get textContent(){return this.valueText+this.children.map(x=>x.textContent).join('');}
  append(...xs){this.children.push(...xs);}
  appendChild(x){this.append(x);}
  replaceChildren(){this.children=[];}
  addEventListener(k,f){this['on'+k]=f;}
  click(){this.onclick();}
  setAttribute(k,v){this[k]=v;}
  querySelector(q){return this.children.find(x=>x.tag===q||'.'+x.className===q);}
  getContext(){return new Proxy({},{get:()=>()=>{}});}
  focus(){} scrollIntoView(){} remove(){}
}
const document=new Element('document');
document.createElement=t=>new Element(t);
document.getElementById=id=>elements[id];
const elements=Object.fromEntries(IDS.map(id=>[id,new Element('div')]));
elements.payload.textContent=DATA;
elements.assembly.hidden=elements.graph.hidden=true;
""".replace('IDS', json.dumps(ids)).replace('DATA', json.dumps(payload))
checks = """
assert.equal(current,0);
assert.ok(el('text').textContent.includes(funcs[0].name));
assert.ok(el('origin').textContent.includes('unconfirmed'));
assert.ok(el('graph').textContent.includes('Control flow'));
assert.ok(el('text').textContent.includes('Blood decompiler'));
assert.ok(el('meta').textContent.includes('Partial instruction listing · 2 decode failures'));
assert.equal(el('asm').hidden,false);
document.onkeydown({key:'a'});
assert.equal(el('assembly').hidden,false);
assert.equal(el('listing').children.length,2);
assert.ok(el('listing').textContent.includes(funcs[0].name));
assert.equal(el('ops').textContent,'COPY\\n'+funcs[0].name);
el('listing').children[1].click();
assert.ok(el('ops').textContent.includes('No raw p-code'));
el('refs').querySelector('button').click();
assert.equal(el('listing').children.length,0);
assert.equal(current,1);
el('back').click(); assert.equal(current,0);
assert.ok(el('opstitle').textContent.includes('0x14'));
el('forward').click(); assert.equal(current,1);
document.onkeydown({key:'g'}); assert.equal(el('graph').hidden,false);
el('query').value='0x10';el('query').oninput();
document.onkeydown({key:'Enter',target:el('query')}); assert.equal(current,0);
assert.equal(el('results').children.length,1);
changeAt('0x10',{name:'new name'});
changeAt('0x11',{comment:'hello & <world>'});
changeAt('0x11',{bookmark:true});
const saved=exportProject();
assert.equal(saved.functions[0].name,'new name');
assert.equal(saved.functions[0].original_name,funcs[0].name);
assert.equal(saved.functions[0].c,funcs[0].c);
assert.equal(saved.bookmarks[0].address,'0x11');
assert.equal(saved.comments[0].text,'hello & <world>');
stepEdit(false);
assert.equal(exportProject().bookmarks.length,0);
stepEdit(true);
assert.deepEqual(exportProject(),saved);
baseline=serializedEdits();
openProject(saved);
assert.equal(editHistory.length,0);
assert.equal(displayName(funcs[0]),'new name');
assert.deepEqual(exportProject(),saved);
assert.throws(()=>inspectProject({...saved,comments:[{address:'oops'}]}));
"""
subprocess.run(['node'], input=prelude + script + checks, text=True, check=True)
for optional in [dict(instructions=[]), {}]:
    legacy = {k: v for k, v in fixture.items() if k != 'instructions'}
    legacy.update(optional)
    empty = base64.b64encode(json.dumps(legacy).encode()).decode()
    subprocess.run(['node'], input=prelude.replace(payload, empty) + script + """
assert.equal(el('asm').hidden,true);
document.onkeydown({key:'a'});
assert.equal(el('assembly').hidden,true);
assert.ok(el('text').textContent.includes(funcs[0].name));
""", text=True, check=True)
print('desk checks passed')
