import assert from 'node:assert/strict';

export async function checkTransactions({page,openFile,downloadProject,viewport,pairs}){
  const el=id=>page.locator('#'+id);
  const key=s=>page.keyboard.press(s);
  const source={...pairs,extra:{notes:['keep']},comments:[
    {address:'0x0010',type:'EOL',text:'original',extra:1},
    {address:'0x10',type:'EOL',text:'second',extra:2}],
    labels:[
      {address:'0x10',name:'left',exsanguinate_label:true,extra:3},
      {address:'0x20',name:'right',exsanguinate_label:true,extra:4},
      {address:'0x30',name:'reserved',namespace:'Exsanguinate::',extra:5}]};
  await openFile(source);
  assert(await el('historyButton').isDisabled());
  await key('m');
  const preview=async text=>{
    await el('batchText').fill(text);
    assert(await el('batchApply').isDisabled());
    await el('batchPreview').click();
  };
  const note='<img id="unexpected"> λ';
  const batch=['0x0010 rename renamed','0x10 comment '+note,'0x10 label right',
    '0x20 label left','0x10 bookmark off','0x20 bookmark on'].join('\n');
  for(const [bad,rule] of [['0x30 rename missing',/function entry/],
    ['0x0010 label extra',/Repeated/],['0x30 label reserved',/already/],
    ['0x30 label right',/already/],['0x30 bookmark yes',/on or bookmark off/],
    ['0x30 label spaces here',/single name/],['0x30 comment '+'a'.repeat(4097),/too long/]]){
    await preview(batch+'\n'+bad);
    assert.match(await el('batchStatus').textContent(),rule);
    assert(await el('batchApply').isDisabled());
    assert(await el('undo').isDisabled());
  }
  await preview(batch);
  assert.equal(await page.locator('#batchReview .edit-row').count(),6);
  assert.equal(await el('unexpected').count(),0);
  assert((await el('batchReview').textContent()).includes(note));
  assert.match(await el('batchStatus').textContent(),/6 changes · 2 addresses/);
  await viewport(320);
  assert(await el('batch').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
  await el('batchText').fill('0x10 comment ignored');
  assert(await el('batchApply').isDisabled());
  assert.equal(await el('batchReview').textContent(),'');
  await key('Escape');
  assert.deepEqual(await downloadProject(),source);
  await el('bulk').click();
  await preview(batch);
  await el('batchApply').click();
  assert.match(await el('undo').getAttribute('title'),/6 changes/);
  const rejected=page.waitForEvent('dialog');
  page.once('dialog',dialog=>dialog.dismiss());
  await openFile(source);
  assert.equal((await rejected).type(),'confirm');
  assert.match(await el('undo').getAttribute('title'),/6 changes/);
  await el('bulk').click();
  await el('batchText').fill('0x10 comment test');
  await key('Control+z');
  assert(await el('undo').isEnabled());
  assert(await el('redo').isDisabled());
  await key('Escape');
  await key('h');
  assert.equal(await page.locator('#historyList button').count(),1);
  assert.equal(await page.locator('#historyReview .edit-row').count(),6);
  assert(await el('historyDialog').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
  await el('historyClose').click();
  await viewport(1280);
  const saved=await downloadProject();
  const expected=structuredClone(source);
  expected.comments[0].text=note;
  [expected.labels[0].name,expected.labels[1].name]=['right','left'];
  expected.bookmarks=[{address:'0x20',category:'Exsanguinate',description:'',type:'Note'}];
  const f=expected.functions[0];
  f.original_name=f.name;
  f.name='renamed';
  if(f.readable!==undefined){f.original_readable=f.readable;delete f.readable;}
  assert.deepEqual(saved,expected);
  await key('Control+z');
  assert.match(await el('status').textContent(),/Unsaved/);
  assert(await el('undo').isDisabled());
  assert.deepEqual(await downloadProject(),source);
  await el('bulk').click();
  await preview('0x10 comment original');
  assert.match(await el('batchStatus').textContent(),/No changes/);
  await el('batchCancel').click();
  await openFile({...source,comments:[{}]});
  assert.match(await el('status').textContent(),/Open failed/);
  assert(await el('redo').isEnabled());
  await el('historyButton').click();
  assert.match(await el('historyList').textContent(),/Undone/);
  await key('Escape');
  await key('Control+Shift+z');
  assert.deepEqual(await downloadProject(),saved);
  await el('undo').click();
  await el('bookmark').click();
  assert(await el('redo').isDisabled());
  await el('undo').click();
  assert.deepEqual(await downloadProject(),source);
  await openFile(saved);
  for(const id of ['undo','redo','historyButton'])assert(await el(id).isDisabled());
  await el('bulk').click();
  assert.equal(await el('batchText').inputValue(),'');
  await preview('0x10 rename\n0x10 comment\n0x10 label\n0x20 bookmark off');
  await el('batchApply').click();
  const cleared=await downloadProject();
  assert.deepEqual(cleared.functions,source.functions);
  assert.deepEqual(cleared.comments,source.comments.slice(1));
  assert.deepEqual(cleared.labels,saved.labels.slice(1));
  assert.deepEqual(cleared.bookmarks,[]);
  await el('undo').click();
  assert.deepEqual(await downloadProject(),saved);
  console.log('Verified grouped edits, preview invalidation, history, metadata, label swaps and file resets');
}
