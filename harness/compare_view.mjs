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
