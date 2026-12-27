"""Run with no arguments for source JS, or pass the exsanguinate binary to check emitted HTML too."""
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


script = ''.join(fragment(file, name) for file, name in (
    ('shell', 'core'), ('editor', 'editor'), ('search', 'search'), ('tree', 'tree')
)) + '\n' + fragment('program', 'program') + '\nstartDesk();'
shell = fragment('shell', 'shell')
malformed = [
    dict(comments=[dict(address='0x10', type='EOL')]),
    dict(comments=[dict(address='0x+1', type='EOL', text='bad address')]),
    dict(comments=[dict(address='0x10', type='EOL', text=12)]),
    dict(comments=[dict(address='0x10', type=None, text='test')]),
    dict(bookmarks=[dict(address='0x10', type='Note', category=False)]),
    dict(bookmarks=[dict(address='0x10', type='Note', description={})]),
    dict(labels=[dict(address='0x10', namespace='Outer::')]),
    dict(labels=[dict(address='0x10', name='label', exsanguinate_label=1)]),
    dict(labels=[dict(address=address, name='label', exsanguinate_label=True)
                 for address in ('0x10', '0x0010')]),
    dict(regions=[dict(address='bad')]),
    dict(functions=[dict(fixture['functions'][0], original_name=123)]),
    dict(functions=[dict(fixture['functions'][0], ranges='0x10')]),
] + [{key: {}} for key in ('comments', 'labels', 'bookmarks', 'regions')]
if len(sys.argv) > 1:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'project.json'
        path.write_bytes(data)
        cmd = [sys.argv[1], 'workbench', str(path)]
        html = subprocess.check_output(cmd).decode()
        assert literal not in html and payload in html and html.count('<script>') == 1
        assert '<title>Exsanguinate · Workbench</title>' in html
        assert "default-src 'none'" in html and "script-src 'sha256-" in html
        emitted = html.split('<script>')[1].split('</script>')[0]
        assert emitted == script and shell in html
        assert base64.b64encode(hashlib.sha256(emitted.encode()).digest()).decode() in html
        bad_rows = [None, {}] + [[dict(fixture['instructions'][0], **change)] for change in
                                [dict(address="foo"), dict(length=0), dict(text=None),
                                 dict(pcode="COPY"), dict(pcode=[0])]]
        bad_data = [json.dumps(dict(fixture, instructions=rows)).encode() for rows in bad_rows]
        bad_data += [json.dumps(dict(fixture, references=rows)).encode() for rows in
                     [None, {}, [dict(at="0x10", to="oops", kind="memory")]]]
        bad_data += [json.dumps(dict(fixture, **change)).encode() for change in malformed]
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
el('back').click(); assert.equal(target,'0x10');
el('forward').click(); assert.equal(target,'0x14');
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
assert.equal(exportProject().bookmarks,undefined);
stepEdit(true);
assert.deepEqual(exportProject(),saved);
baseline=serializedEdits();
openProject(saved);
assert.equal(editHistory.length,0);
assert.equal(displayName(funcs[0]),'new name');
assert.deepEqual(exportProject(),saved);
assert.throws(()=>inspectProject({...saved,comments:[{address:'oops'}]}));
assert.throws(()=>inspectProject({...saved,references:[{at:'0x10',to:'oops',kind:'memory'}]}));
const legacyMark={address:'0x0011',type:'Note',category:'Sanguinate',description:''};
const otherMark={...legacyMark,description:'manual note'};
openProject({...saved,bookmarks:[legacyMark,otherMark]});
visitAddress(0,'0x11');
assert.equal(el('bookmark')['aria-pressed'],'true');
assert.deepEqual(exportProject().bookmarks,[legacyMark,otherMark]);
el('bookmark').click();
assert.deepEqual(exportProject().bookmarks,[otherMark]);
el('bookmark').click();
assert.deepEqual(exportProject().bookmarks,[legacyMark,otherMark]);
const marks=[{...legacyMark,ext:{key:1}},{...saved.bookmarks[0],ext:{key:2}},otherMark];
openProject({...saved,bookmarks:marks});
visitAddress(0,'0x11');
assert.deepEqual(exportProject().bookmarks,marks);
changeAt('0x11',{comment:'changed comment'});
assert.deepEqual(exportProject().bookmarks,marks);
el('bookmark').click();
assert.deepEqual(exportProject().bookmarks,[otherMark]);
stepEdit(false);
assert.deepEqual(exportProject().bookmarks,marks);
stepEdit(false);
assert.equal(dirty(),false);
const split={...saved.functions[0],ranges:[{start:'0x13',end:'0x15'},{start:'0xf',end:'0x11'}]};
const gap={address:'0x12',text:'unowned row',length:1,pcode:[]};
openProject({...saved,functions:[split],instructions:[gap,...saved.instructions]});
pane(false,true);
assert.equal(el('listing').children.length,2);
assert.equal(ownerAt('0x12'),-1);
assert.equal(ownerAt('0x14'),0);
assert.equal(ownerAt('0xf'),0);
visitAddress(-1,'0x12');
assert.ok(el('text').textContent.includes(gap.text));
for(let n=100;n<400;n++)visitAddress(-1,canonical(n));
assert.equal(trail.length,256);
travel(-1);
assert.equal(target,canonical(398));
visitAddress(-1,'0x700');
assert.ok(el('forward').disabled);
openProject({...saved,functions:[split,{...split,address:'0x13'}]});
assert.equal(ownerAt('0x13'),1);
assert.equal(ownerAt('0x14'),-1);
const ref={at:'0x0014',to:'0x900',kind:'memory',source:'IMPORTED'};
openProject({...saved,references:[{...ref,operand:0},{...ref,operand:1}]});
visitAddress(-1,'0x900');
assert.equal(el('refs').children.filter(item=>item.tag==='button').length,2);
assert.match(el('refs').textContent,/operand 0/);
assert.match(el('refs').textContent,/operand 1/);
for(const change of MALFORMED)assert.throws(()=>inspectProject({...saved,...change}));
const names=[{address:'0x11',name:'item',namespace:'Outer::Inner::'},
  {address:'0x12',name:'item',namespace:'Other'}];
openProject({...saved,labels:names});
assert.equal(resolveSymbol('Outer::Inner::item'),'0x11');
assert.equal(resolveSymbol('Other::item'),'0x12');
assert.equal(resolveSymbol('item'),undefined);
assert.deepEqual(exportProject().labels,names);
const blocks=[{start:'0x0010',end:'0x11',next:['0x1A']},{start:'0x001a',end:'0x1b',next:['0x10']}];
openProject({...saved,functions:[{...saved.functions[0],blocks}]});
assert.match(el('graph').textContent,/2 edges shown/);
assert.match(el('graph').textContent,/0x0010 · Entry/);
assert.deepEqual(exportProject().functions[0].blocks,blocks);
openProject(initialProject);
const makeBatch=n=>Array.from({length:256},(_,i)=>canonical(8192+i)+' comment '+n).join('\\n');
assert.throws(()=>parseEdits(makeBatch(0)+'\\n0x0 label test'),/256 edits/);
assert.throws(()=>parseEdits('λ'.repeat(32769)),/64 KiB/);
assert.throws(()=>parseEdits('0x10 label shadow\\n0x20 label shadow'),/already/);
assert.throws(()=>parseEdits('0x10000000000000000 label overflow'),/0x address/);
assert.equal(editHistory.length,0);
commitEdits(parseEdits('0x0010 rename next\\n0x10 label sample\\n0x12 comment test\\n0x11 comment first'));
const edited=exportProject();
commitEdits(parseEdits('0x11 comment'));
stepEdit(false);
assert.deepEqual(exportProject(),edited);
stepEdit(false);
assert.equal(dirty(),false);
assert.deepEqual(exportProject(),initialProject);
for(let n=0;n<17;n++)commitEdits(parseEdits(makeBatch(n)));
assert.equal(editHistory.length,16);
assert.equal(redoHistory.length,0);
for(let n=0;n<16;n++)stepEdit(false);
assert.equal(edits.size,256);
assert.ok([...edits.values()].every(row=>row.comment==='0'));
for(let n=0;n<262;n++)changeAt('0x10',{comment:String(n)});
assert.equal(editHistory.length,256);
assert.equal(editHistory[0].rows[0].before.comment,'5');
"""
checks = checks.replace('MALFORMED', json.dumps(malformed))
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
