"""project_check.py BW FILE...: `bw analyze` must be valid JSON and say the same as the text commands."""
import sys,json,subprocess,time
bw=sys.argv[1]
run=lambda *a: subprocess.run([bw,*a],capture_output=True).stdout.decode('utf8','replace')
for f in sys.argv[2:]:
    t=time.time(); raw=run('analyze',f); dt=time.time()-t; j=json.loads(raw); F=j['functions']; bad=[]
    want=[l.split()[:2] for l in run('functions',f).splitlines()]
    if [[x['address'],str(int(x['end'],16)-int(x['address'],16))] for x in F]!=want: bad.append('functions')
    stubs=[(int(x['address'],16),int(x['end'],16)) for x in F if x['import']]   # their one jump is not in the document
    want=sorted(' '.join(l.split()[:3]) for l in run('xrefs',f).splitlines())
    want=[w for w in want if not any(s<=int(w.split()[0],16)<e for s,e in stubs)]
    got=sorted(f"{r['at']} {r['kind']} {r['to']}" for x in F if not x['import'] for r in x['references'])
    if got!=want: bad.append(f'references: {len(set(got)-set(want))} extra, {len(set(want)-set(got))} missing')
    blocks={}; cur=None
    for l in run('cfg',f).splitlines():
        w=l.split()
        if w[0]=='function': cur=w[1]; blocks[cur]=[]
        else: blocks[cur].append((w[0],w[1],tuple(w[2:])))
    wrong=[x['address'] for x in F if not x['import'] and [(b['start'],b['end'],tuple(b['next'])) for b in x['blocks']]!=blocks.get(x['address'])]
    if wrong: bad.append(f'blocks {len(wrong)} {wrong[:3]}')
    text=run('decomp',f); lost=sum(x['c'] not in text for x in F if not x['import'])
    if lost: bad.append(f'c {lost}')
    print(f.split('/')[-1],'functions',len(F),'imports',sum(x['import'] for x in F),'complete',sum(x.get('complete',False) for x in F),'strings',len(j['strings']),'MB',round(len(raw)/1e6,1),'seconds',round(dt,2),'differences',bad or 'none')
