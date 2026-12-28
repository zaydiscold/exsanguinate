// node harness/desk_types.mjs build/exsanguinate [GHIDRA_HOME]
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {homedir, tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

assert(process.argv[2], 'Pass the Exsanguinate executable');
const binary=resolve(process.argv[2]);
const ghidra=process.argv[3] && resolve(process.argv[3]);
if(ghidra) assert.match(readFileSync(join(ghidra,'Ghidra/application.properties'),'utf8'),/^application\.version=12\.0\.3$/m);
const here=dirname(fileURLToPath(import.meta.url));
const require=createRequire(import.meta.url);
const dirs=path=>existsSync(path)?readdirSync(path).map(name=>join(path,name)):[];
const cached=dirs(join(homedir(),'.npm/_npx')).map(path=>join(path,'node_modules/playwright'));
const {chromium}=require(process.env.PLAYWRIGHT_PATH||cached.find(existsSync)||'playwright');
const shells=dirs(join(homedir(),'Library/Caches/ms-playwright')).filter(path=>path.includes('chromium_headless_shell-'));
const executablePath=process.env.HEADLESS_SHELL||shells.flatMap(dirs).map(path=>join(path,'chrome-headless-shell')).find(existsSync);
const work=mkdtempSync(join(tmpdir(),'exsanguinate-desk-types-'));
const put=(name,data)=>{const path=join(work,name);writeFileSync(path,data);return path;};
const run=(...args)=>execFileSync(binary,args,{encoding:'utf8',timeout:20000});
const source=`<?xml version="1.0" encoding="UTF-8"?>
<?program_dtd version="1"?>
<PROGRAM NAME="Desk Type Fixture" EXE_FORMAT="ELF64" IMAGE_BASE="00402000">
  <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:gcc" ENDIAN="little"/>
  <DATATYPES>
    <STRUCTURE NAME="Packet" NAMESPACE="/wire" SIZE="0x4">
      <REGULAR_CMT>Imported packet &amp; header</REGULAR_CMT>
      <MEMBER OFFSET="0x0" DATATYPE="word" DATATYPE_NAMESPACE="/" NAME="tag" SIZE="0x2">
        <REGULAR_CMT>Literal &lt;field&gt; &amp; café</REGULAR_CMT>
      </MEMBER>
      <MEMBER OFFSET="0x2" DATATYPE="word" DATATYPE_NAMESPACE="/" NAME="count" SIZE="0x2"/>
    </STRUCTURE>
    <STRUCTURE NAME="Packet" NAMESPACE="/other" SIZE="0x1">
      <MEMBER OFFSET="0x0" DATATYPE="byte" DATATYPE_NAMESPACE="/" NAME="other" SIZE="0x1"/>
    </STRUCTURE>
    <ENUM NAME="Mode" NAMESPACE="/wire" SIZE="0x1">
      <ENUM_ENTRY NAME="OFF" VALUE="0"/><ENUM_ENTRY NAME="ON" VALUE="1"/>
    </ENUM>
  </DATATYPES>
  <MEMORY_MAP>
    <MEMORY_SECTION NAME=".data" START_ADDR="00402000" LENGTH="0x80" PERMISSIONS="rwx">
      <MEMORY_CONTENTS FILE_NAME="source.bytes" FILE_OFFSET="0x0"/>
    </MEMORY_SECTION>
    <MEMORY_SECTION NAME=".next" START_ADDR="00402080" LENGTH="0x20" PERMISSIONS="rw"/>
  </MEMORY_MAP>
  <CODE><CODE_BLOCK START="00402008" END="00402009"/></CODE>
  <DATA><DEFINED_DATA ADDRESS="00402018" DATATYPE="Packet" DATATYPE_NAMESPACE="/wire" SIZE="0x4"/></DATA>
  <COMMENTS><COMMENT ADDRESS="00402018" TYPE="end-of-line">Keep this original annotation</COMMENT></COMMENTS>
</PROGRAM>`;

const verify=`import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Structure;

public class VerifyDeskTypes extends GhidraScript {
    private void check(boolean condition, String message) {
        if (!condition) throw new IllegalStateException(message);
    }
    @Override public void run() throws Exception {
        var manager = currentProgram.getDataTypeManager();
        var packet = (Structure) manager.getDataType(new CategoryPath("/wire"), "Packet");
        var wrapper = (Structure) manager.getDataType(new CategoryPath("/wire"), "Envelope");
        check(packet != null && packet.getLength() == 4, "packet length");
        check("opcode".equals(packet.getComponentAt(0).getFieldName()), "edited field");
        check("Literal <field> & café".equals(packet.getComponentAt(0).getComment()), "preserved comment");
        check("count".equals(packet.getComponentAt(2).getFieldName()), "unchanged field");
        check(wrapper != null && wrapper.getLength() == 8, "envelope length");
        check(wrapper.getComponentAt(0).getDataType().isEquivalent(packet), "nested packet");
        check(wrapper.getComponentAt(4).getLength() == 1, "mode size");
        check(wrapper.getComponentAt(4).getDataType().getName().equals("Mode"), "nested enum");
        for (long offset : new long[] { 0x402018L, 0x402030L, 0x402040L, 0x402048L }) {
            var data = currentProgram.getListing().getDefinedDataAt(toAddr(offset));
            check(data != null, "missing defined data at " + offset);
            check(data.getDataType().isEquivalent(offset < 0x402040L ? packet : wrapper), "instance type");
            check(currentProgram.getMemory().getByte(toAddr(offset)) == (byte)(offset - 0x402000L), "preserved byte");
        }
        println("DESK_TYPES_OK");
    }
}
`;

let browser;
try {
  const bytes=put('source.bytes',Uint8Array.from({length:128},(_,i)=>i));
  const original=JSON.parse(run('import-xml',put('source.xml',source),bytes));
  original.extra={note:['retain',123]};
  original.instructions=[{address:'0x402004',length:2,text:'synthetic instruction',pcode:[]}];
  const render=project=>pathToFileURL(put('desk.html',run('workbench',put('in.json',JSON.stringify(project))))).href;
  browser=await chromium.launch({headless:true,executablePath,args:['--disable-background-networking']});
  const context=await browser.newContext({offline:true, viewport:{width:1280,height:800}});
  const page=await context.newPage();
  page.setDefaultTimeout(4500);
  const errors=[];
  page.on('pageerror',error=>errors.push(error.message));
  page.on('console',msg=>{if(msg.type()==='error')errors.push(msg.text());});
  await page.route(/^https?:/,route=>{errors.push(route.request().url());return route.abort();});
  const el=id=>page.locator('#'+id);
  const field=(index,label)=>el('structFields').locator('.struct-field').nth(index).getByLabel(label,{exact:true});
  const save=async()=>{
    const [dl]=await Promise.all([page.waitForEvent('download'),el('save').click()]);
    assert.equal(dl.suggestedFilename(),'exsanguinate-project.json');
    return JSON.parse(readFileSync(await dl.path(),'utf8'));
  };
  const open=async project=>el('file').setInputFiles({name:'project.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(project))});
  const go=async address=>{
    await el('location').click();
    await el('field').fill(address);
    await el('apply').click();
  };
  const preview=async (name,start,end='')=>{
    await el('applyTypeName').fill(name);
    await el('applyTypeStart').fill(start);
    await el('applyTypeEnd').fill(end);
    assert(await el('applyTypeCommit').isDisabled());
    await el('applyTypePreview').click();
    return el('applyTypeStatus').textContent();
  };

  await page.goto(render(original));
  await go('0x402019');
  await el('typedLocation').getByRole('button',{name:'Defined data · Packet + 0x1'}).click();
  await el('text').getByRole('button',{name:'Packet',exact:true}).click();
  assert.match(await el('text').innerText(),/Structure layout/);
  assert.match(await el('text').innerText(),/Literal <field> & café/);
  await el('text').getByRole('button',{name:'Edit structure'}).click();
  assert(await el('structSize').evaluate(input=>input.readOnly));
  await field(0,'Field name').fill('opcode');
  await field(1,'Offset').fill('0x1');
  await el('structSave').click();
  assert.match(await el('structError').textContent(),/overlap/);
  await field(1,'Offset').fill('0x0');
  await field(1,'Data type').fill('/wire/Packet');
  await el('structSave').click();
  assert.match(await el('structError').textContent(),/cannot contain itself/);
  await field(1,'Offset').fill('0x2');
  await field(1,'Data type').fill('/word');
  await el('structSave').click();
  assert.match(await el('text').innerText(),/opcode/);
  assert.match(await el('status').textContent(),/Unsaved/);
  const edited=structuredClone(original);
  edited.data_types[0].children.find(row=>row.name==='tag').name='opcode';
  assert.deepEqual(await save(),edited);
  await page.keyboard.press('Control+z');
  assert.match(await el('text').innerText(),/tag/);
  assert.deepEqual(await save(),original);
  await page.keyboard.press('Control+Shift+z');
  assert.match(await el('text').innerText(),/opcode/);

  await el('newType').click();
  await page.setViewportSize({width:320,height:780});
  await el('structName').fill('Envelope');
  await el('structPath').fill('/wire');
  await el('structSize').fill('0x8');
  await field(0,'Field name').fill('packet');
  await field(0,'Data type').fill('/wire/Packet');
  await el('structAdd').click();
  assert.equal(await field(1,'Offset').inputValue(),'0x4');
  await field(1,'Field name').fill('mode');
  await field(1,'Data type').fill('/wire/Mode');
  await el('structAdd').click();
  await el('structFields').getByRole('button',{name:'Remove field'}).last().click();
  assert(await el('structDialog').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
  await el('structSave').click();
  assert.equal(await el('title').textContent(),'Envelope');
  assert.match(await el('text').innerText(),/packet/);
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await el('text').getByRole('button',{name:'Apply at address'}).click();
  assert.equal(await el('applyTypeName').inputValue(),'/wire/Envelope');
  assert(await el('applyTypeDialog').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
  await el('applyTypeCancel').click();
  await page.setViewportSize({width:1280,height:800});

  await el('applyType').click();
  for(const [name,start,end,rule] of [
    ['Packet','0x402030','',/ambiguous/],
    ['/wire/Packet','402030','',/hexadecimal/],
    ['/wire/Packet','0x402030','0x402032',/whole instances/],
    ['/wire/Packet','0x402030','0x402029',/reversed/],
    ['/wire/Packet','0x40207e','',/one mapped memory region/],
    ['/wire/Packet','0x4020a0','',/one mapped memory region/],
    ['/wire/Packet','0x402002','',/instruction/],
    ['/wire/Packet','0x402007','',/code block/],
    ['/wire/Packet','0x402016','',/defined data/],
    ['/wire/Packet','0xffffffffffffffff','',/address space/],
    ['/other/Packet','0x402000','0x402100',/at most 256/],
  ]){
    assert.match(await preview(name,start,end),rule);
    assert(await el('applyTypeCommit').isDisabled());
  }
  assert.match(await preview('/wire/Packet','0x00402030'),/1 instance · 4 bytes each · 0x402030–0x402033 inclusive/);
  await el('applyTypeCommit').click();
  assert.match(await el('typedLocation').innerText(),/Packet/);

  await el('applyType').click();
  assert.match(await preview('/wire/Envelope','0x402040','0x40204f'),/2 instances · 8 bytes each/);
  await el('applyTypeEnd').fill('0x402047');
  assert(await el('applyTypeCommit').isDisabled());
  await el('applyTypeEnd').fill('0x40204f');
  await el('applyTypePreview').click();
  await el('applyTypeCommit').click();
  assert.match(await el('typedLocation').innerText(),/Envelope/);
  await el('historyButton').click();
  assert.match(await el('historyList').innerText(),/Apply \/wire\/Envelope.*2 instances/);
  assert.match(await el('historyReview').innerText(),/0x402048/);
  await el('historyClose').click();
  await go('0x40204b');
  assert.match(await el('typedLocation').innerText(),/Envelope \+ 0x3/);
  await el('typedLocation').getByRole('button').click();
  await el('text').getByRole('button',{name:'Envelope',exact:true}).click();
  assert.match(await el('refs').innerText(),/Uses/);

  const saved=await save();
  const expected=structuredClone(edited);
  expected.data_types.push({kind:'structure',name:'Envelope',namespace:'/wire',size:'8',children:[
    {kind:'member',offset:'0x0',datatype:'Packet',datatype_namespace:'/wire',size:'4',name:'packet'},
    {kind:'member',offset:'0x4',datatype:'Mode',datatype_namespace:'/wire',size:'1',name:'mode'},
  ]});
  expected.defined_data.push(
    {address:'0x402030',datatype:'Packet',datatype_namespace:'/wire',size:'4'},
    ...['0x402040','0x402048'].map(address=>({address,datatype:'Envelope',datatype_namespace:'/wire',size:'8'})));
  assert.deepEqual(saved,expected);
  await el('undo').click();
  assert.match(await el('status').textContent(),/Unsaved/);
  const unsaved=structuredClone(expected);
  unsaved.defined_data.splice(-2);
  assert.deepEqual(await save(),unsaved);
  await el('undo').click();
  await el('undo').click();
  assert.deepEqual(await save(),edited);
  for(let i=0;i<3;i++)await el('redo').click();
  assert.deepEqual(await save(),expected);

  await open(saved);
  await page.waitForFunction(()=>document.getElementById('undo').disabled);
  assert(await el('historyButton').isDisabled());
  assert.deepEqual(await save(),saved);
  await page.goto(render(saved));
  await go('0x402048');
  assert.match(await el('typedLocation').innerText(),/Envelope/);

  const opaque={kind:'structure',name:'Opaque',size:'4',children:[
    {kind:'member',offset:'0',size:'4',name:'header',datatype:'int'},
  ]};
  const high={...saved,format:'Highest address fixture',data_types:[...saved.data_types,opaque],
    regions:[...saved.regions,{address:'0xfffffffffffff000',name:'Top',size:4096}]};
  await open(high);
  await page.getByText(/Highest address fixture/).waitFor();
  await el('tree').click();
  await el('query').fill('Opaque');
  await el('results').getByRole('button',{name:/^Opaque/}).click();
  await el('text').getByRole('button',{name:'Edit structure'}).click();
  assert(await field(0,'Offset').evaluate(input=>input.readOnly));
  assert(await field(0,'Data type').evaluate(input=>input.readOnly));
  await field(0,'Field name').fill('renamed_header');
  await el('structSave').click();
  assert.match(await el('text').innerText(),/renamed_header/);
  await el('applyType').click();
  assert.match(await preview('/Opaque','0xfffffffffffffff0'),/1 instance/);
  await el('applyTypeCommit').click();
  await el('typedLocation').getByRole('button').click();
  await el('text').getByRole('button',{name:'Opaque',exact:true}).click();
  assert.match(await el('refs').innerText(),/0xfffffffffffffff0|Opaque/);
  await el('applyType').click();
  assert.match(await preview('/other/Packet','0xffffffffffffffff'),/1 instance.*0xffffffffffffffff/);
  await el('applyTypeCommit').click();
  assert.deepEqual((await save()).defined_data.at(-1),
    {address:'0xffffffffffffffff',datatype:'Packet',datatype_namespace:'/other',size:'1'});
  const blank={bloodwork_project:1,functions:[],strings:[],regions:[{address:'0x0',size:4,name:'scratch'}]};
  await page.goto(render(blank));
  await el('newType').click();
  await el('structName').fill('Header');
  await el('structSize').fill('1');
  await el('structSave').click();
  await el('applyType').click();
  assert.match(await preview('/Header','0x0'),/1 instance/);
  await el('applyTypeCommit').click();
  await el('undo').click();
  await el('undo').click();
  assert.deepEqual(await save(),blank);
  assert.deepEqual(errors,[]);
  console.log('Offline Chromium verified structure fields, placement guards, history, high addresses and JSON reopen.');

  const savedPath=put('saved.json',JSON.stringify(saved));
  const result=put('returned.xml',run('export-xml',savedPath,bytes));
  const roundtrip=JSON.parse(run('import-xml',result,bytes));
  for(const field of ['data_types','defined_data','comments','code_blocks'])assert.deepEqual(roundtrip[field],saved[field]);
  console.log('Exsanguinate XML exporter and reimport preserved the edited type and data records.');

  if(ghidra) {
    put('VerifyDeskTypes.java',verify);
    const output=execFileSync('python3',['-I',join(here,'slot.py'),'ghidra','--',
      join(ghidra,'support/analyzeHeadless'),work,'DeskTypes','-import',result,'-noanalysis',
      '-deleteProject','-max-cpu','1','-scriptPath',work,'-postScript','VerifyDeskTypes.java'],
      {encoding:'utf8',timeout:180000,env:{...process.env,_JAVA_OPTIONS:'-Duser.home='+work}});
    assert.match(output,/VerifyDeskTypes.java> DESK_TYPES_OK/,output.slice(-3500));
    console.log('Ghidra 12.0.3 verified both layouts, four typed instances and unchanged bytes.');
  }
} finally {
  await browser?.close();
  rmSync(work,{recursive:true,force:true});
}
