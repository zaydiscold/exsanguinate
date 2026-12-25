"""sweepall.py BW LIST OUT COMMAND... [--limit SECONDS]: run every command on every file; exit code, signal, time, peak memory, first bad words."""
import sys,subprocess,resource,os,time,json
from concurrent.futures import ThreadPoolExecutor
a=sys.argv[1:]; lim=30
if '--limit' in a: i=a.index('--limit'); lim=float(a[i+1]); del a[i:i+2]
bw,lst,outp,*cmds=a; files=[l.strip() for l in open(lst) if l.strip()]
def one(j):
    c,f=j; t=time.time()
    try: p=subprocess.run(['/usr/bin/time','-l',bw,c,f],capture_output=True,timeout=lim)
    except subprocess.TimeoutExpired: return dict(cmd=c,file=f,rc='timeout',sec=lim)
    e=p.stderr.decode('utf8','replace').splitlines(); mem=next((int(l.split()[0]) for l in e if 'maximum resident' in l),0); usr=next((float(l.split()[2]) for l in e if ' real ' in l),0)
    head=[l for l in e if 'real' not in l and not l.startswith('  ')][:2]
    bad=sorted({w for w in ('malformed','invalid ','no supported','unknown binary') if w.encode() in p.stdout[:200] or (b'\n'+w.encode()) in p.stdout})
    return dict(cmd=c,file=f,rc=p.returncode,sec=round(time.time()-t,2),user=usr,mb=round(mem/1e6),out=len(p.stdout),err=head,bad=bad)
with ThreadPoolExecutor(4) as x: R=list(x.map(one,[(c,f) for f in files for c in cmds]))
json.dump(R,open(outp,'w'))
for c in cmds:
    r=[x for x in R if x['cmd']==c]; print(c,'runs',len(r),{k:sum(x['rc']==k for x in r) for k in {x['rc'] for x in r}},'bad words',sum(bool(x.get('bad')) for x in r),'seconds',round(sum(x['sec'] for x in r),1))
