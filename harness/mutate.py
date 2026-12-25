"""mutate.py BW COUNT SEED FILE... (COMMANDS=info,cfg to choose): damage each file a little and see whether bw stops with an error or crashes."""
import sys,random,subprocess,collections,re,os,concurrent.futures as cf
bw,count,seed=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]); files=sys.argv[4:]
W=[0,1,0x7f,0x80,0xff,0xffff,0x7fffffff,0x80000000,0xffffffff,0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff,0xfffffffffffffff0]
def one(j):
    f,k=j; rng=random.Random(f'{seed}{f}{k}'); b=bytearray(open(f,'rb').read()); n=len(b); log=[]
    for _ in range(rng.choice([1,1,1,2,3])):
        r=rng.random(); at=rng.randrange(min(n,rng.choice([64,512,4096,n])))
        if r<.1: b=b[:rng.randrange(n)]; n=max(1,len(b)); log.append(('cut',n)); b=b or bytearray(1); continue
        at=min(at,n-1)
        if r<.4: v=rng.getrandbits(8); b[at]=v; log.append((at,1,v))
        else:
            w=rng.choice([2,4,8]); at&=~(w-1); v=rng.choice(W) if rng.random()<.8 else rng.getrandbits(8*w); v&=(1<<8*w)-1; b[at:at+w]=v.to_bytes(w,'little'); b=b[:n]; log.append((at,w,hex(v)))
    p=f'fz/mut/{os.path.basename(f)}.{seed}.{k}'; open(p,'wb').write(b); out=[]
    for c in os.environ.get('COMMANDS','info,symbols,functions').split(','):
        try: r=subprocess.run([bw,c,p],capture_output=True,timeout=10); rc=r.returncode; e=r.stderr.decode('utf8','replace')
        except subprocess.TimeoutExpired: rc='timeout'; e=''
        if rc not in(0,2): out.append((c,rc,next((l for l in e.split('\n') if '.blood' in l),e[:200].replace('\n',' ')),log))
    if out: return p,out
    os.unlink(p)
seen=collections.defaultdict(list)
with cf.ThreadPoolExecutor(6) as ex:
    for r in ex.map(one,[(f,k) for f in files for k in range(count)]):
        if r:
            for c,rc,e,log in r[1]: seen[(rc,re.sub(r'0x[0-9a-f]+|\b\d{4,}\b','N',e))].append((c,r[0],log))
print('files',len(files)*count,'kinds of crash',len(seen))
for k,v in sorted(seen.items(),key=lambda x:-len(x[1])): print(len(v),k,v[0])
