"""sweephash.py BW LIST OUT WORKERS COMMAND...: exit code, user time, peak memory and output hash of every command on every file."""
import sys,subprocess,os,json,hashlib,collections
from concurrent.futures import ThreadPoolExecutor
bw,lst,outp,n,*cmds=sys.argv[1:]; files=[l for l in open(lst).read().split('\n') if l]
def one(j):
    c,f=j
    try: p=subprocess.run(['/usr/bin/time','-l',bw,c,f],capture_output=True,timeout=20)
    except subprocess.TimeoutExpired: return dict(cmd=c,file=f,rc='timeout')
    e=p.stderr.decode('utf8','replace').splitlines()
    mem=next((int(l.split()[0]) for l in e if 'maximum resident' in l),0); usr=next((float(l.split()[2]) for l in e if ' real ' in l),0)
    return dict(cmd=c,file=f,rc=p.returncode,user=usr,mb=mem/1e6,out=len(p.stdout),sha=hashlib.sha1(p.stdout).hexdigest(),err=e[:2] if p.returncode else [])
with ThreadPoolExecutor(int(n)) as x: R=list(x.map(one,[(c,f) for f in files for c in cmds]))
json.dump(R,open(outp,'w'))
for c in cmds:
    r=[x for x in R if x['cmd']==c]; print(c,len(r),dict(collections.Counter(str(x['rc']) for x in r)),'user s',round(sum(x.get('user',0) for x in r),1),'max MB',round(max(x.get('mb',0) for x in r)))
bad=[x for x in R if x['rc'] not in (0,)]
for x in bad[:12]: print(x['cmd'],x['rc'],x['file'],x.get('err'))
