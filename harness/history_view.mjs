// node harness/history_view.mjs /path/to/exsanguinate [--limits]
// Only local synthetic projects and a private, offline Chromium shell.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync, spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {homedir, tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const require = createRequire(import.meta.url);
assert(process.argv[2], 'pass the executable path');
const binary = resolve(process.argv[2]);
const stress = process.argv.includes('--limits');
const dirs = path => existsSync(path) ? readdirSync(path).map(x => join(path, x)) : [];
const cached = dirs(join(homedir(), '.npm/_npx')).map(dir => join(dir, 'node_modules/playwright'));
const {chromium} = require(process.env.PLAYWRIGHT_PATH || cached.find(existsSync) || 'playwright');
const shells = dirs(join(homedir(), 'Library/Caches/ms-playwright')).filter(p => p.includes('chromium_headless_shell-'));
const executablePath = process.env.HEADLESS_SHELL || shells.flatMap(dirs).map(d => join(d,'chrome-headless-shell')).find(existsSync);

const root = mkdtempSync(join(tmpdir(), 'exsanguinate-history-'));
const input = join(root, 'α input.json'), store = join(root, 'saved versions');
const limits = {maxBuffer: 68 * 1024 * 1024, timeout: 30000};
const run = (...args) => execFileSync(binary, args, limits);
const save = (dir,bytes,note) => {
  writeFileSync(input,bytes);
  return JSON.parse(run('history','save',input,dir,note)).version;
};
function rejected(args, pattern){
  const result = spawnSync(binary, ['history','browse',...args], limits);
  assert(!result.error && result.status > 0 && result.stdout.length === 0, result.error);
  assert.match(result.stderr.toString(),pattern);
}
const allowed = new Set();
function pageFile(name, data){
  const path = join(root,name);
  writeFileSync(path,data);
  const url = pathToFileURL(path).href;
  allowed.add(url);
  return url;
}
const hostile = '</div></script><img id="unexpected" src="https://example.invalid/x" onerror="alert(1)"> 🎵';
const comment = 'Café λ\nReview "copy" & diff\t' + hostile;
const fn = (address,name) => ({address,name,import:false,blocks:[],references:[],c:'void f(void){}'});
function snapshot(i){
  const item = {bloodwork_project:1, processor:'x86-64', format:'ELF64', entry:'0x1000',
    functions:[fn('0x1000','start_'+i)], strings:[], label:hostile, value:12300};
  if(i===52){
    item.functions.push(fn('0x2000','helper'));
    item.comments=[{address:'0x1000',type:'EOL',text:hostile}];
    item.labels=[{address:'0x2000',name:'entry'}];
  }
  if(i===51)item.strings=[{address:'0x3000',text:'old',utf16:false}];
  return Buffer.from(JSON.stringify(item,null,2).replace('12300','1.2300e+04').replaceAll('\n','\r\n')+' \t\r\n');
}
const errors = [];
let browser;
try {
  rejected([store],/no such file/i);
  rejected([store,'unexpected'],/usage/);
  assert.equal(save(store,snapshot(1),'First save'),1);
  const one=pageFile('one.html',run('history','browse',store));
  for(let i=2;i<=52;i++){
    const note=i===52?comment:i===51?'':i===3?'Μ'.repeat(2048):'Snapshot '+i;
    assert.equal(save(store,snapshot(i),note),i);
  }
  const html=run('history','browse',store+'/');
  const expectedDesk=run('workbench',input);
  assert(!html.includes(hostile)&&!html.includes(store)&&!html.includes('start_52'));
  const history=pageFile('history.html',html);
  const record=join(store,'v00000034.snapshot');
  const damaged=readFileSync(record);
  damaged[damaged.length-1]^=1;
  rmSync(record);
  writeFileSync(record,damaged);
  rejected([store],/corrupt|checksum/);
  // A valid envelope cannot turn a malformed project into a workbench.
  const body=damaged.subarray(0,damaged.length-32);
  body[20+body.readUInt32LE(16)]=33;
  writeFileSync(record,Buffer.concat([body,createHash('sha256').update(body).digest()]));
  rejected([store],/corrupt/);
  rmSync(record);
  rejected([store],/missing/);

  // A directory with a valid version-zero index can result from an interrupted first save.
  const empty=join(root,'empty');
  mkdirSync(empty);
  const marker=Buffer.alloc(16);
  marker.write('EXSHIST1');
  writeFileSync(join(empty,'.head'),Buffer.concat([marker,createHash('sha256').update(marker).digest()]));
  const none=pageFile('none.html',run('history','browse',empty));
  const large=join(root,'large');
  const max=Buffer.alloc(16*1024*1024,32);
  snapshot(1).copy(max);
  assert.equal(save(large,max,'Large project'),1);
  const maxPage=stress?pageFile('one-large.html',run('history','browse',large)):null;
  for(let i=2;i<=3;i++)assert.equal(save(large,max,'Large project'),i);
  rejected([large],/64 MiB/);
  for(const path of [store,empty,large,input])rmSync(path,{recursive:true,force:true});

  let many;
  if(stress){
    // Build the full valid sequence directly to avoid quadratic repeated appends.
    const dir=join(root,'full');
    mkdirSync(dir);
    function record(path,body){
      writeFileSync(join(dir,path),Buffer.concat([body,createHash('sha256').update(body).digest()]));
    }
    const tiny=Buffer.from('{"bloodwork_project":1,"functions":[],"strings":[]}');
    const header=Buffer.alloc(20);
    header.write('EXSHIST1');
    for(let i=1;i<=10000;i++){
      const note=Buffer.from('Record #'+i+'.');
      header.writeBigUInt64LE(BigInt(i),8);
      header.writeUInt32LE(note.length,16);
      record('v'+i.toString(16).padStart(8,'0')+'.snapshot',Buffer.concat([header,note,tiny]));
    }
    record('.head',header.subarray(0,16));
    many=pageFile('full.html',run('history','browse',dir));
    rmSync(dir,{recursive:true});
  }

  browser=await chromium.launch({headless:true,executablePath,args:['--disable-background-networking']});
  const context=await browser.newContext({offline:true,acceptDownloads:true,viewport:{width:1180,height:860}});
  context.setDefaultTimeout(5000);
  context.on('request',r=>{
    const url=r.url();
    if(!allowed.has(url)&&!url.startsWith('blob:'))errors.push('Unexpected request '+url);
  });
  context.on('page',p=>{
    p.on('pageerror',e=>errors.push(String(e)));
    p.on('dialog',d=>{errors.push(d.message());void d.dismiss();});
    p.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
  });
  const page=await context.newPage();
  const el=id=>page.locator('#'+id);
  const checkWidth=async()=>{
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  };
  const download=async(p,id)=>{
    const ready=p.waitForEvent('download');
    await p.locator('#'+id).click();
    const d=await ready;
    assert.equal(await d.failure(),null);
    return [d.suggestedFilename(),readFileSync(await d.path())];
  };
  async function original(n){
    const [name,data]=await download(page,'download');
    assert.equal(name,'exsanguinate-v'+n+'.json');
    assert.deepEqual(data,snapshot(n));
  }
  async function open(n){
    const opened=context.waitForEvent('page');
    await el('open').click();
    const desk=await opened;
    assert.match(await desk.locator('#title').textContent(),new RegExp('start_'+n+' · 0x1000'));
    assert.equal(await desk.locator('#unexpected').count(),0);
    assert(await desk.evaluate(()=>window.opener===null));
    return desk;
  }
  await page.goto(none);
  assert.match(await el('empty').textContent(),/No versions/);
  assert(await el('details').isHidden());
  await page.goto(one);
  assert.equal(await el('version').textContent(),'Version 1');
  assert(await el('compare').isHidden());
  await original(1);
  await page.goto(history);
  assert.equal(await el('version').textContent(),'Version 52');
  assert.equal(await el('total').textContent(),'52');
  assert.equal(await el('comment').textContent(),comment);
  assert.equal(await el('size').textContent(),snapshot(52).length.toLocaleString('en-US')+' bytes');
  assert.equal(await el('unexpected').count(),0);
  assert.equal(await el('compare').inputValue(),'51');
  const changes=()=>el('counts').locator('td:last-child').allTextContents();
  assert.deepEqual(await changes(),['+1','0','-1','0','+1','+1','0']);
  await el('compare').selectOption('1');
  assert.deepEqual(await changes(),['+1','0','0','0','+1','+1','0']);
  await checkWidth();
  await original(52);
  const fromHistory=await page.evaluate(()=>{
    const content=id=>document.getElementById(id).textContent;
    const slot=document.getElementById('snapshots').lastElementChild.textContent;
    return btoa(atob(content('prefix'))+slot+atob(content('suffix')));
  });
  assert.deepEqual(Buffer.from(fromHistory,'base64'),expectedDesk);
  const desk=await open(52);
  await desk.locator('#rename').click();
  await desk.locator('#field').fill('restored_λ');
  await desk.keyboard.press('Enter');
  const [filename,updated]=await download(desk,'save');
  assert.equal(filename,'exsanguinate-project.json');
  const project=JSON.parse(updated);
  assert.equal(project.functions[0].name,'restored_λ');
  assert.equal(project.functions[0].original_name,'start_52');
  await desk.close();
  await original(52);
  writeFileSync(input,updated);
  const reopened=await context.newPage();
  await reopened.goto(pageFile('workbench.html',run('workbench',input)));
  assert.match(await reopened.locator('#title').textContent(),/restored_λ/);
  await reopened.close();

  await el('older').click();
  assert.equal(await el('version').textContent(),'Version 2');
  await el('v2').press('ArrowUp');
  assert.equal(await el('comment').textContent(),'Μ'.repeat(2048));
  await el('v3').press('End');
  await original(1);
  await (await open(1)).close();
  await el('search').fill('nothing found');
  assert(await el('details').isHidden());
  await el('search').fill('Version 51');
  assert.equal(await el('comment').textContent(),'No comment');
  assert.deepEqual(await changes(),['Changed','0','+1','0','0','0','0']);
  await original(51);
  await el('search').fill('CAFÉ');
  assert.equal(await el('version').textContent(),'Version 52');
  await el('search').fill('');
  for(const width of [760,375,320]){
    await page.setViewportSize({width,height:720});
    await checkWidth();
    assert(await el('open').isVisible());
  }
  if(stress){
    page.setDefaultTimeout(30000);
    await page.goto(many);
    assert.equal(await el('total').textContent(),'10,000');
    assert.equal(await el('version').textContent(),'Version 10000');
    await el('v10000').press('End');
    assert.equal(await el('version').textContent(),'Version 1');
    await el('search').fill('Record #5833.');
    assert.equal(await el('version').textContent(),'Version 5833');
    await el('compare').selectOption('404');
    assert.equal(await el('base').textContent(),'v404');
    await page.goto(maxPage);
    const [,bytes]=await download(page,'download');
    assert.deepEqual(bytes,max);
    console.log('History browser passed 10,000-version navigation and exact 16 MiB download.');
  }
  assert.deepEqual(errors,[]);
  console.log('History browser passed offline pagination, counts, exact downloads, workbench edits, reopen and refusal checks.');
} finally {
  if(browser)await browser.close();
  rmSync(root,{recursive:true,force:true});
}
