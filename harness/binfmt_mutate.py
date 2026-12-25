"""binfmt_mutate.py DUMPER COUNT SEED FILE...: damage headers and tables, or cut the file; report crashes, hangs and memory."""
import sys,random,subprocess,os,tempfile,struct,collections
from concurrent.futures import ThreadPoolExecutor
d,n,seed,files=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4:]
data=[open(f,'rb').read() for f in files]; tmp=tempfile.mkdtemp()
def spots(b):
    if b[:4]==b'\x7fELF':
        o=struct.unpack_from('<Q',b,0x28)[0]; k=struct.unpack_from('<H',b,0x3c)[0]; r=[(o,64*k)]
        for i in range(k):
            t,=struct.unpack_from('<I',b,o+64*i+4); off,size=struct.unpack_from('<QQ',b,o+64*i+24)
            if t in(2,3,4,9,11,18) and size: r.append((off,size))
        return r
    pe,=struct.unpack_from('<I',b,60); return [(pe,0x200)]+EXP.get(id(b),[])
EXP={}
for f,b in zip(files,data):
    if b[:2]==b'MZ':
        pe,=struct.unpack_from('<I',b,60); opt=pe+24; m,=struct.unpack_from('<H',b,opt); dd=opt+(112 if m==0x20b else 96); rva,size=struct.unpack_from('<II',b,dd)
        ns,=struct.unpack_from('<H',b,pe+6); so=opt+struct.unpack_from('<H',b,pe+20)[0]
        for i in range(ns):
            vs,va,rs,rp=struct.unpack_from('<IIII',b,so+40*i+8)
            if va<=rva<va+max(vs,rs): EXP[id(b)]=[(rp+rva-va,40),(rp+rva-va,size)]
def one(i):
    r=random.Random(seed*1000003+i); k=r.randrange(len(data)); b=bytearray(data[k]); s=spots(data[k])
    if r.random()<.15: b=b[:r.randrange(len(b))]
    else:
        for _ in range(r.choice((1,1,2,4,12))):
            off,size=r.choice(s); at=off+r.randrange(max(size,1)); v=r.choice((0,1,0x7f,0x80,0xff,r.randrange(256)))
            w=r.choice((1,1,2,4,8))
            if at+w<=len(b): b[at:at+w]=bytes([v])*w
    p=f'{tmp}/{i}'; open(p,'wb').write(b)
    try: q=subprocess.run(['/usr/bin/time','-l',d,p],capture_output=True,timeout=20); mem=next((int(l.split()[0]) for l in q.stderr.decode('utf8','replace').splitlines() if 'maximum resident' in l),0); res='refused' if b'refused' in q.stdout else 'not read' if b'not a file' in q.stdout else 'read'
    except subprocess.TimeoutExpired: os.rename(p,f'{p}.hang'); return 'HANG',0,p
    if q.returncode: return f'CRASH {q.returncode} '+q.stderr.decode('utf8','replace')[:200],mem,p
    os.unlink(p); return res,mem/1e6,p
with ThreadPoolExecutor(6) as x: R=list(x.map(one,range(n)))
print(collections.Counter(r[0] for r in R)); print('most memory, MB %.1f'%max((r[1] for r in R if 'CRASH' not in r[0]),default=0)); print([r[2] for r in R if r[0][0] in 'CH'][:5])
