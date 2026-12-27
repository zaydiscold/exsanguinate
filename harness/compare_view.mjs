// Run with Node, Playwright and an offline Chromium shell.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {existsSync, readFileSync, mkdtempSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {homedir, tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const require = createRequire(import.meta.url);
const [, , executable, demo] = process.argv;
assert(executable,'pass the executable path and optionally an analyzed sample');
const binary = resolve(executable);
const run = (...args) => execFileSync(binary, args, {encoding:'utf8',timeout:30000,maxBuffer:64*1024*1024});
const dirs = path => existsSync(path) ? readdirSync(path).map(x => join(path, x)) : [];
const cached = dirs(join(homedir(), '.npm/_npx')).map(dir => join(dir, 'node_modules/playwright'));
const {chromium} = require(process.env.PLAYWRIGHT_PATH || cached.find(existsSync) || 'playwright');
const shells = dirs(join(homedir(), 'Library/Caches/ms-playwright')).filter(p => p.includes('chromium_headless_shell-'));
const executablePath = process.env.HEADLESS_SHELL || shells.flatMap(dirs).map(d => join(d,'chrome-headless-shell')).find(existsSync);
const root = mkdtempSync(join(tmpdir(), 'exsanguinate-compare-'));
const errors = [];
const baseFile=join(root,'α & base.json'), targetFile=join(root,'β target.json');
const before='0xf000000000000010', after='0xf000000000001010';
const hostile='</script><img id="unexpected" src="x" onerror=alert(1)> λ';
const project=(functions,extra={})=>({bloodwork_project:1,format:'ELF64',processor:'x86-64',functions,...extra});
const fn=(address,name,extra={})=>({address,name,import:false,named_by_file:true,references:[],...extra});
const call=(at,to)=>({kind:'call',at,to});
const body=(name,lines)=>({complete:true,c:'int '+name+'(void) {\n'+lines.join('\n')+'\n}'});
function testProject(old){
  const addr=old?before:after, plus=n=>'0x'+(BigInt(addr)+BigInt(n)).toString(16);
  const symbol=old?'old_c':'new_c';
  return project([
    fn(old?'0x0010':'0x110','anchor',{bytes:old?'aa0102':'aB0102',
      references:[call(old?'0x11':'0x111',old?'0x20':'0x120')],
      ...body('anchor',old?['    return 1;']:['    int value = 2;','    return value;'])}),
    fn(old?'0x20':'0x120',old?'legacy':'fresh',{bytes:'beef'}),
    fn(addr,'annotated',{end:plus(16),bytes:'12',annotations:[{kind:'mark',address:plus(4),text:hostile}]}),
    fn('0x40','external',{import:true}),
    fn('0x50',old?'retired':'introduced'),
    fn('0x60','swap_a',{bytes:old?'a1':'b1'}),
    fn('0x70','swap_b',{bytes:old?'b1':'a1'}),
    fn('0x80',symbol,body(symbol,['    return 65;'])),
    fn('0x90',hostile,{bytes:'aaee'}),
    fn('0xa0','unclear',{bytes:'a7',references:[call('0xa7','0xfff')]}),
    fn('0xb0','redirected',{bytes:'a8',references:[call('0xb7',old?'0x20':'0x110')]}),
  ],{
    comments:[{type:'EOL',address:plus(1),text:old?'prior':'updated'},
      {type:'EOL',address:plus(5),text:'same'},{type:'EOL',address:'0x7777',text:'unowned note'}],
    bookmarks:old?[{address:plus(2),type:'Note',category:'Sanguinate',description:'check item'}]:[],
    unrelated:'not included in review'
  });
}
function build(a,b){
  writeFileSync(baseFile,JSON.stringify(a));
  writeFileSync(targetFile,JSON.stringify(b));
  const args=['compare',baseFile,targetFile];
  const normal=run(...args),report=JSON.parse(normal);
  if(process.env.COMPARE_BASELINE){
    assert.equal(execFileSync(process.env.COMPARE_BASELINE,args,{encoding:'utf8',maxBuffer:64*1024*1024}),normal);
  }
  const html=run(...args,'--html');
  assert(!html.includes(root)&&!html.includes(hostile)&&!html.includes('not included in review'));
  const script=html.match(/<script>([\s\S]+?)<\/script>/)[1];
  const hash=createHash('sha256').update(script).digest('base64');
  assert(html.includes("default-src 'none'")&&html.includes("script-src 'sha256-"+hash+"'"));
  const payload=html.match(/<div hidden id='comparison'>([a-zA-Z0-9+/=]+)<\/div>/)[1];
  assert.equal(Buffer.from(payload,'base64').toString('utf8'),normal);
  const path=join(root,'comparison.html');
  writeFileSync(path,html);
  return {normal,report,url:pathToFileURL(path).href};
}
let browser;
try{
  const {normal,report,url}=build(testProject(true),testProject(false));
  assert.equal(report.matched.length,8);
  assert.equal(report.uncertain.length,4);
  assert.equal(report.removed.length,1);
  assert.equal(report.added.length,1);
  browser=await chromium.launch({headless:true,executablePath,args:['--disable-background-networking']});
  const context=await browser.newContext({offline:true,viewport:{width:1280,height:800}});
  const page=await context.newPage();
  page.setDefaultTimeout(3500);
  page.on('pageerror',e=>errors.push(e.message));
  page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
  await page.route(/^https?:/,route=>{errors.push(route.request().url());return route.abort();});
  const el=selector=>page.locator(selector);
  const text=selector=>el(selector).textContent();
  const click=selector=>el(selector).click();
  const key=k=>page.keyboard.press(k);
  const filter=kind=>click('[data-kind="'+kind+'"]');
  const tab=kind=>click('[data-tab="'+kind+'"]');
  const layout=async width=>{
    await page.setViewportSize({width,height:800});
    const overflowing=await page.evaluate(()=>[...document.querySelectorAll('html,body,nav,main,header,footer,.tools,.scope,.pair,.cell,#identities,#evidence,#details,#filters,#tabs')].filter(e=>e.scrollWidth>e.clientWidth+1).map(e=>[e.tagName,e.id,e.className,e.scrollWidth,e.clientWidth]));
    assert.deepEqual(overflowing,[],'overflow at '+width+'px '+JSON.stringify(overflowing.slice(0,5)));
  };
  await page.goto(url);
  assert.deepEqual(errors,[]);
  assert.equal(await text('#baseFile'),'α & base.json');
  assert.equal(await text('#targetFile'),'β target.json');
  assert.equal(await text('#stats'),'8 matched pairs · 6 unpaired');
  assert.equal(await el('#results button').count(),14);
  assert.equal(await el('#unexpected').count(),0);
  assert.equal(await text('[data-kind="renamed"] b'),'2');
  assert.equal(await text('[data-kind="annotations"] b'),'1');
  for(const type of ['changed','unchanged','uncertain']){
    assert.equal(Number(await text('[data-kind="'+type+'"] b')),report.matched.filter(r=>r.status===type).length+(type==='uncertain'?report.uncertain.length:0));
  }
  assert.match(await text('#evidence'),/aa 01 02/);
  await click('[data-source="c"]');
  assert.equal(await el('.cell.diff').count(),3);
  assert.equal(await el('.pair:last-child .line pre').count(),2);
  await click('#differences');
  assert.equal(await el('#evidence .line').count(),3);
  assert(!(await text('#evidence')).includes('int anchor'));
  await click('#differences');
  for(const width of [320,390,768,820,1280])await layout(width);
  await el('#sort').selectOption('before');
  await el('#search').fill('anchor');
  await tab('calls');
  assert.match(await text('#evidence'),/0x20 · legacy/);
  await click('#evidence .before button');
  assert.match(await text('#identities'),/fresh/);
  assert.match(await text('#explanation'),/Renamed/);
  await click('#return');
  assert.match(await text('#identities'),/anchor/);
  assert.match(await text('#evidence'),/fresh/);
  assert.equal(await el('#search').inputValue(),'anchor');
  assert.equal(await el('#sort').inputValue(),'before');
  await click('#reset');
  await filter('annotations');
  assert.match(await text('#evidence'),/Sanguinate/);
  assert.match(await text('#evidence'),/updated/);
  assert.match(await text('#evidence'),/\+0x4/);
  assert(!(await text('#evidence')).includes('unowned note'));
  assert.equal(await el('.cell.note.diff').count(),3);
  assert.equal(await el('#evidence .pair').filter({hasText:'prior'}).filter({hasText:'updated'}).count(),1);
  await click('#differences');
  assert(!(await text('#evidence')).includes('same'));
  assert((await text('#evidence')).includes('Sanguinate'));
  await click('#differences');
  assert.equal(await el('#unexpected').count(),0);
  for(const width of [320,1280])await layout(width);
  await click('#reset');
  await key('/');
  await el('#search').fill('UPDATED');
  assert.equal(await el('#results button').count(),1);
  assert((await text('#identities')).includes(before));
  assert.equal(await el('#evidence .found').count(),1);
  await el('#search').fill('int value');
  assert.equal(await el('#results button').count(),1);
  assert.equal(await el('[data-source="c"]').getAttribute('aria-pressed'),'true');
  assert.match(await text('#evidence .found'),/int value/);
  await el('#search').fill('0x0010');
  assert.equal(await el('#results button').count(),1);
  await el('#search').fill(after);
  assert.equal(await el('#results button').count(),1);
  await key('Escape');
  await filter('renamed');
  assert.equal(await el('#results button').count(),2);
  await key('j');
  assert.match(await text('#explanation'),/normalized c/i);
  await key('k');
  await key('m');
  assert.match(await text('#progress'),/^1 of 14/);
  await el('#pending').check();
  assert.equal(await el('#results button').count(),1);
  await click('#review');
  assert(await el('#empty').isVisible());
  await click('#reset');
  await filter('uncertain');
  await el('#search').fill('swap_a');
  assert.equal(await el('#results button').count(),2);
  assert.match(await text('#explanation'),/Conflicting/);
  assert.equal(await el('.identity h2').count(),1);
  await el('#search').fill('unclear');
  await tab('calls');
  assert.match(await text('#evidence'),/Unresolved/);
  await click('#reset');
  await filter('added');
  assert.match(await text('#identities'),/introduced/);
  await el('#sort').selectOption('name');
  await filter('deleted');
  assert.match(await text('#identities'),/retired/);
  assert.equal(await el('.identity h2').count(),1);
  const event=page.waitForEvent('download');
  await click('#download');
  const download=await event;
  assert.equal(download.suggestedFilename(),'exsanguinate-comparison.json');
  assert.equal(readFileSync(await download.path(),'utf8'),normal);
  console.log('Native JSON preserved. Verified status counts, body views, annotation offsets, call navigation, filtering, local review marks and escaping.');
  const many=Array.from({length:125},(_,i)=>fn('0x'+(i+10).toString(16),'item_'+i,{bytes:'1234'}));
  many[0].annotations=Array.from({length:165},(_,i)=>({text:'Note '+i}));
  many[1].bytes='cc'.repeat(4096);
  many[2].c='a'.repeat(16383)+'😀'+'B'.repeat(55000);
  many[3].name='a'.repeat(2048);
  const large=project(many);
  await page.goto(build(large,large).url);
  assert.equal(await el('#results button').count(),60);
  await tab('annotations');
  await click('#later');await click('#later');
  assert.equal(await el('.cell.note.before').count(),5);
  await el('#search').fill('Note 99');
  assert.equal(await el('#results button').count(),1);
  assert.equal(await text('#window'),'161–165 of 165');
  assert.match(await text('#evidence .found'),/Note 99/);
  await click('#reset');
  await click('#next');
  await click('#later');
  assert.match(await text('#evidence'),/0x500/);
  await click('#next');
  await click('[data-source="c"]');
  await click('#later');
  assert((await text('#evidence')).includes('😀'));
  assert(!(await text('#evidence')).includes('\ufffd'));
  await click('#next');
  for(const width of [320,1280])await layout(width);
  await click('#nextPage');await click('#nextPage');
  assert.equal(await el('#results button').count(),5);
  await click('#prevPage');
  assert.equal(await text('#position'),'61 / 125');
  await el('#search').fill('item_124');
  assert.equal(await el('#results button').count(),1);
  assert.match(await text('#identities'),/item_124/);
  await page.goto(build(project([]),project([])).url);
  assert.match(await text('#empty'),/Neither/);
  assert(await el('#review').isDisabled());
  await page.goto(build(project([fn('0x40','source',{bytes:'cc'})]),
    project([fn('0x40','source',{bytes:'cc'})],{processor:'aarch64'})).url);
  assert.match(await text('#context'),/unavailable/i);
  assert.match(await text('#explanation'),/Uncertain/);
  assert.match(await text('#decisionLabel'),/Transfer needs the same processor/);
  console.log('Verified pagination across 125 results, 165 annotations and large bodies, empty and cross-processor comparisons, and widths from 320 to 1280.');
  const sourceWithLines=(n,changed)=>Array.from({length:n},(_,i)=>i===125&&changed?'    return 12345;':'    a += '+i+';');
  const list=old=>project([
    fn('0x10','caller',{bytes:'0a',references:[call('0x12','0x20'),call('0x14','0x30'),...(old?[]:[call('0x11','0x30')])]}),
    fn('0x20','same_target',{bytes:'0b'}),
    fn('0x30','other_target',{bytes:'0c'}),
    fn('0x40','long_text',body('long_text',sourceWithLines(520,!old))),
    fn('0x50','duplicates',{bytes:'0e',annotations:old?['identical','identical']:['identical']}),
  ]);
  await page.goto(build(list(true),list(false)).url);
  assert.equal(await el('.call.diff').count(),1);
  assert((await text('.call.diff')).includes('+0x1'));
  await click('#differences');
  assert.equal(await el('.call').count(),1);
  await click('.call button');
  await click('#return');
  assert.equal(await el('.call').count(),1);
  await el('#search').fill('12345');
  assert.equal(await text('#window'),'81–160 of 522');
  assert.match(await text('#context'),/alignment limit/);
  assert.match(await text('#evidence .found'),/12345/);
  await click('#differences');
  assert.equal(await el('.line.diff').count(),2);
  await el('#search').fill('duplicates');
  assert.equal(await el('.note.diff').count(),1);
  assert.equal(await el('.note').count(),3);
  console.log('Verified repeated annotation counts, added call alignment, cross-page C search and differences-only filtering.');
  const bigNames=project([fn('0xfffffffffffffff1','zebra'),fn('0xfffffffffffffff0','alpha'),fn('0x20','beta')]);
  await page.goto(build(bigNames,bigNames).url);
  const titles=()=>el('#results strong').allTextContents();
  for(const side of ['before','after']){
    await el('#sort').selectOption(side);
    assert.deepEqual(await titles(),['beta','alpha','zebra']);
  }
  await el('#sort').selectOption('name');
  assert.deepEqual(await titles(),['alpha','beta','zebra']);
  await click('#reset');
  assert.deepEqual(await titles(),['zebra','alpha','beta']);
  await checkDecisions(page,layout);
  if(demo){
    const snapshot=JSON.parse(run('analyze',resolve(demo)));
    const same=build(snapshot,snapshot);
    await page.goto(same.url);
    assert(same.report.matched.length>0);
    assert.equal(await text('[data-kind="changed"] b'),'0');
    assert.equal(await text('[data-kind="moved"] b'),'0');
    assert((await text('#identities')).includes(same.report.matched[0].before.address));
    console.log('Verified '+same.report.matched.length+' matched pairs on the analyzed sample.');
  }
  for(const args of [[baseFile,targetFile,'--other'],[baseFile,targetFile,'--html','--html']]){
    const p=spawnSync(binary,['compare',...args],{timeout:10000});
    assert.equal(p.status,2);
    assert.equal(p.stdout.length,0);
  }
  writeFileSync(targetFile,'{}');
  for(const inputs of [[baseFile,targetFile],[targetFile,baseFile]]){
    const p=spawnSync(binary,['compare',...inputs,'--html'],{timeout:10000});
    assert.equal(p.status,1);
    assert.equal(p.stdout.length,0);
  }
  assert.deepEqual(errors,[]);
  console.log('Rejected invalid flags and projects without emitting partial HTML. No runtime errors or network requests.');
}finally{
  await browser?.close();
  rmSync(root,{recursive:true,force:true});
}

async function checkDecisions(page,layout){
  const el=id=>page.locator('#'+id);
  const click=id=>el(id).click();
  const key=value=>page.keyboard.press(value);
  const counts=()=>el('decisionCounts').textContent();
  const choose=value=>el('decisionFilter').selectOption(value);
  const hash=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
  async function download(id,expectedName){
    const event=page.waitForEvent('download');
    await click(id);
    const file=await event;
    assert.equal(file.suggestedFilename(),expectedName);
    return readFileSync(await file.path());
  }
  const save=()=>download('saveDecisions','exsanguinate-review.json');
  const asBytes=data=>Buffer.isBuffer(data)?data:Buffer.from(typeof data==='string'?data:JSON.stringify(data));
  async function load(data,answer){
    let prompted=false;
    if(answer!==undefined)page.once('dialog',async dialog=>{
      assert.equal(dialog.type(),'confirm');
      prompted=true;
      if(answer)await dialog.accept();else await dialog.dismiss();
    });
    await el('decisionFile').setInputFiles({name:'review.json',mimeType:'application/json',buffer:asBytes(data)});
    await page.waitForFunction(()=>!document.getElementById('loadDecisions').disabled&&!document.getElementById('decisionNotice').hidden);
    assert.equal(prompted,answer!==undefined);
    return el('decisionNotice').textContent();
  }
  const fixture=old=>project(['decode','skipped','implicit'].map((name,i)=>{
    const address='0x'+((1+i)*(old?16:256)).toString(16);
    return fn(address,old?name:'sub_'+address.slice(2),{named_by_file:old,blocks:[],bytes:['aa112233','bb334455','cc556677'][i],
      end:'0x'+(BigInt(address)+4n).toString(16)});
  }),{strings:[],comments:old?['0x11','0x21','0x31'].map(address=>({address,text:'reviewed λ '+address,type:'end-of-line'})):[]});
  const a=fixture(true),b=fixture(false);
  const {url,normal}=build(a,b);
  await page.goto(url);
  assert.match(await counts(),/^0 accepted · 0 rejected · 3 undecided$/);
  await click('accept');
  await key('m');
  await key('j');
  await key('r');
  await key('j');
  await key('a');
  await key('x');
  assert.match(await counts(),/^1 accepted · 1 rejected · 1 undecided · Unsaved$/);
  await choose('accept');
  assert.match(await el('identities').textContent(),/decode/);
  await choose('reject');
  assert.match(await el('identities').textContent(),/skipped/);
  await choose('undecided');
  assert.match(await el('identities').textContent(),/implicit/);
  await click('reset');
  assert.match(await el('progress').textContent(),/^1 of 3/);
  const downloaded=await save();
  const expected={
    exsanguinate_review:1,base_sha256:hash(baseFile),target_sha256:hash(targetFile),
    decisions:[
      {before:'0x10',after:'0x100',decision:'accept'},
      {before:'0x20',after:'0x200',decision:'reject'}
    ]
  };
  assert.deepEqual(JSON.parse(downloaded),expected);
  assert(downloaded.length<512);
  assert.equal((await download('download','exsanguinate-comparison.json')).toString(),normal);
  assert(!(await counts()).includes('Unsaved'));
  const review=join(root,'review.json');
  const args=['transfer',baseFile,targetFile,'--review',review];
  writeFileSync(review,downloaded);
  const separate=await page.context().browser().newContext({offline:true,viewport:{width:390,height:800}});
  try{
    const session=await separate.newPage();
    session.setDefaultTimeout(3500);
    session.on('pageerror',e=>errors.push(e.message));
    await session.route(/^https?:/,route=>{errors.push(route.request().url());return route.abort();});
    const movedBase=join(root,'moved-base.json'),movedTarget=join(root,'moved-target.json');
    writeFileSync(movedBase,readFileSync(baseFile));
    writeFileSync(movedTarget,readFileSync(targetFile));
    const other=join(root,'reopened.html');
    writeFileSync(other,run('compare',movedBase,movedTarget,'--html'));
    await session.goto(pathToFileURL(other).href);
    const selected=session.waitForEvent('filechooser');
    await session.locator('#loadDecisions').click();
    await (await selected).setFiles(review);
    await session.waitForFunction(()=>document.getElementById('decisionNotice').textContent.startsWith('Loaded'));
    assert.equal(await session.locator('#decisionCounts').textContent(),'1 accepted · 1 rejected · 1 undecided');
    assert.equal(await session.locator('#progress').textContent(),'0 of 3 reviewed');
    assert.equal(await session.locator('#accept').getAttribute('aria-pressed'),'true');
    await session.locator('#next').click();
    assert.equal(await session.locator('#reject').getAttribute('aria-pressed'),'true');
    await session.locator('#next').click();
    assert(await session.locator('#clearDecision').isDisabled());
  }finally{await separate.close();}
  const transfer=JSON.parse(run(...args));
  assert.deepEqual(transfer.functions.map(f=>f.name),['decode','sub_200','sub_300']);
  assert.deepEqual(transfer.comments,[{address:'0x101',text:'reviewed λ 0x11',type:'end-of-line'}]);
  assert.deepEqual(transfer.functions.slice(1),b.functions.slice(1));
  const saved=join(root,'transferred.json');
  writeFileSync(saved,JSON.stringify(transfer));
  assert(run('workbench',saved).startsWith('<!doctype html>'));
  await page.reload();
  assert.equal(await counts(),'0 accepted · 0 rejected · 3 undecided');
  assert.match(await load(downloaded),/^Loaded 2 decisions/);
  assert.equal(await el('accept').getAttribute('aria-pressed'),'true');
  assert.match(await el('progress').textContent(),/^0 of 3/);
  await click('review');
  await click('clearDecision');
  assert.match(await load(downloaded,false),/canceled/);
  assert.match(await counts(),/^0 accepted · 1 rejected · 2 undecided · Unsaved$/);
  assert.match(await load(downloaded,true),/^Loaded/);
  assert.match(await el('progress').textContent(),/^1 of 3/);
  assert.deepEqual(await save(),downloaded);
  await choose('undecided');
  await click('accept');
  assert(await el('empty').isVisible());
  await click('reset');
  await key('j');await key('j');await click('clearDecision');
  assert.deepEqual(await save(),downloaded);
  for(const width of [320,820,1280])await layout(width);
  const [yes,no]=expected.decisions;
  const one=change=>({...expected,decisions:[{...yes,...change}]});
  const both=(first,second)=>({...expected,decisions:[first,second]});
  const raw=downloaded.toString();
  const bad=[
    '[]','{','null',raw+'{}',raw.slice(0,-1)+',}',raw.replace(':1,',':1.0,'),raw.replace(':1,',':1e0,'),
    raw.replace('{"exsanguinate_review"','{"exsanguinate_\\u0072eview":1,"exsanguinate_review"'),
    raw.replace('"before"','"be\\u0066ore":"0x10","before"'),
    raw.replace('"decision":"accept"','"decision":"reject","decision":"accept"'),
    '\ufeff'+raw,Buffer.from([0xff,0xfe]),{...expected,exsanguinate_review:2},{...expected,extra:0},
    {...expected,base_sha256:expected.target_sha256,target_sha256:expected.base_sha256},
    {...expected,base_sha256:expected.base_sha256.toUpperCase()},
    {...expected,target_sha256:expected.target_sha256.slice(0,-1)},
    {...expected,decisions:null},{...expected,decisions:[null]},
    {...expected,decisions:[{before:yes.before,decision:'accept'}]},
    one({decision:'Accept'}),one({decision:true}),one({extra:'unknown'}),
    one({before:16}),one({before:'0X10'}),one({before:'0x0010'}),one({after:'0x0100'}),
    one({before:yes.after,after:yes.before}),one({before:'0x9999'}),one({after:'0x9999'}),
    both(yes,yes),both(yes,{...yes,decision:'reject'}),both(no,{...yes,after:no.after}),
    both({...yes,after:no.after},{...no,after:yes.after}),both(no,{...yes,before:no.before})
  ];
  const rejectNative=bytes=>{
    writeFileSync(review,bytes);
    const result=spawnSync(binary,args,{timeout:10000});
    assert(result.status>0&&!result.stdout.length&&result.stderr.length,'Native transfer accepted invalid review '+bytes.subarray(0,300).toString());
  };
  await click('reset');
  assert.match(await el('identities').textContent(),/decode/);
  await click('reject');
  const prior=await counts();
  for(const value of bad){
    const bytes=asBytes(value);
    assert.match(await load(bytes),/^Load failed/);
    assert.equal(await counts(),prior);
    assert.equal(await el('reject').getAttribute('aria-pressed'),'true');
    rejectNative(bytes);
  }
  const tooLarge=join(root,'oversize.json');
  writeFileSync(tooLarge,Buffer.alloc(16*1024*1024+1,32));
  await el('decisionFile').setInputFiles(tooLarge);
  assert.match(await el('decisionNotice').textContent(),/16 MiB/);
  assert.equal(await counts(),prior);
  await click('accept');
  assert.deepEqual(await save(),downloaded);
  for(const path of [baseFile,targetFile]){
    const original=readFileSync(path);
    writeFileSync(path,Buffer.concat([original,Buffer.from('\n')]));
    const same=run('compare',baseFile,targetFile);
    assert.equal(same,normal);
    const stale=join(root,'stale.html');
    writeFileSync(stale,run('compare',baseFile,targetFile,'--html'));
    await page.goto(pathToFileURL(stale).href);
    assert.match(await load(downloaded),path===baseFile?/Base project differs/:/Target project differs/);
    assert.equal(await counts(),'0 accepted · 0 rejected · 3 undecided');
    rejectNative(downloaded);
    writeFileSync(path,original);
  }
  await page.goto(url);
  const reordered=JSON.stringify({...expected,decisions:[no,yes]},null,2)
    .replace('"before"','"be\\u0066ore"').replace('"accept"','"\\u0061ccept"');
  assert.match(await load(reordered),/^Loaded 2/);
  assert.deepEqual(await save(),downloaded);
  writeFileSync(review,reordered);
  assert.deepEqual(JSON.parse(run(...args)),transfer);
  assert.match(await load({...expected,decisions:[]}),/^Loaded 0/);
  writeFileSync(review,await save());
  assert.deepEqual(JSON.parse(run(...args)),b);
  console.log('Browser review reopened and transferred only the accepted pair. Rejected '+bad.length+' malformed reviews, both stale inputs and a file over 16 MiB.');
  const comparison=build(testProject(true),testProject(false));
  await page.goto(comparison.url);
  await choose('unpaired');
  assert.equal(await el('accept').isDisabled(),true);
  assert.equal(await el('reject').isDisabled(),true);
  await click('reset');
  await el('search').fill('swap_a');
  assert.equal(await el('accept').isDisabled(),true);
  await click('next');await key('a');
  const empty=JSON.parse(await save());
  assert.deepEqual(empty.decisions,[]);
  assert.match(await load({...empty,decisions:[{before:'0x60',after:'0x60',decision:'accept'}]}),/^Load failed/);
  await el('search').fill('external');
  assert.equal(await el('accept').isEnabled(),true);
  await click('reject');
  await el('search').fill(before);
  await click('accept');
  const wide=await save();
  assert.deepEqual(JSON.parse(wide).decisions,[{before,after,decision:'accept'},{before:'0x40',after:'0x40',decision:'reject'}]);
  await page.reload();
  assert.match(await load(wide),/^Loaded 2/);
  assert.match(await counts(),/^1 accepted · 1 rejected · 6 undecided$/);
  console.log('Verified conflict refusal, 64-bit decision addresses and independent session marks.');
}
