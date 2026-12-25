"""macho_mutate.py PROGRAM COUNT SEED FILE...: damage load commands, export trie and symbol tables of thin Mach-O files, or cut them; plus one file made to give as many names as allowed."""
import sys,random,subprocess,os,tempfile,struct,collections
from concurrent.futures import ThreadPoolExecutor
d,n,seed,files=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4:]; tmp=tempfile.mkdtemp()
data=[open(f,'rb').read() for f in files]
def spots(b):
    n,sz=struct.unpack_from('<II',b,16); p=32; r=[(0,32+sz)]
    for _ in range(n):
        k,z=struct.unpack_from('<II',b,p)
        if k==0x80000033: t=struct.unpack_from('<II',b,p+8); r+=[t]*4
        if k in(0x22,0x80000022) and struct.unpack_from('<I',b,p+44)[0]: r+=[struct.unpack_from('<II',b,p+40)]*4
        if k==2: a,c,s,l=struct.unpack_from('<4I',b,p+8); r+=[(a,16*c),(s,l)]
        p+=z
    return r
SP=[spots(b) for b in data]
def run(p):
    try: q=subprocess.run(['/usr/bin/time','-l',d,p],capture_output=True,timeout=20)
    except subprocess.TimeoutExpired: return 'HANG',0,p
    e=q.stderr.decode('utf8','replace'); mem=next((int(l.split()[0]) for l in e.splitlines() if 'maximum resident' in l),0)/1e6
    if q.returncode: return f'CRASH {q.returncode} {e[:200]}',mem,p
    o=q.stdout.decode('utf8','replace'); os.unlink(p)
    if not o: return 'not read as Mach-O',mem,p
    return ('trie '+('refused' if 'trie None' in o else 'read')+', symtab '+('refused' if 'symtab None' in o else 'read')),mem,p
def one(i):
    r=random.Random(seed*1000003+i); k=r.randrange(len(data)); b=bytearray(data[k])
    if r.random()<.1: b=b[:r.randrange(len(b))]
    else:
        for _ in range(r.choice((1,1,2,4,12))):
            off,size=r.choice(SP[k]); at=off+r.randrange(max(size,1)); v=r.choice((0,1,0x7f,0x80,0xff,r.randrange(256))); w=r.choice((1,1,2,4))
            if at+w<=len(b): b[at:at+w]=bytes([v])*w
    p=f'{tmp}/{i}'; open(p,'wb').write(b); return run(p)
with ThreadPoolExecutor(6) as x: R=list(x.map(one,range(n)))
c=collections.Counter(r[0] for r in R); print(sum(c.values()),dict(c)); print('most memory, MB %.1f, largest file %.1f MB'%(max(r[1] for r in R),max(map(len,data))/1e6)); print([r[2] for r in R if r[0][0] in 'CH'][:5])
# a trie of 4 MB whose names share one long prefix: once just under eight times its size, once over
def u3(v): return bytes((v&127|128,(v>>7)&127|128,(v>>14)&127|128,v>>21))
def broom(pre,a,leaves):
    hub=2+pre+1+4; t=bytearray(b'\0\1'+b'a'*pre+b'\0'+u3(hub)); st=hub+2+a*6; bl=2+leaves*6; ls=st+a*bl
    t+=bytes((0,a))+b''.join(bytes((65+i,0))+u3(st+i*bl) for i in range(a))
    for i in range(a): t+=bytes((0,leaves))+b''.join(bytes((65+j,0))+u3(ls+(i*leaves+j)*4) for j in range(leaves))
    return bytes(t+b'\2\0\x10\0'*(a*leaves))
for pre,a,l in ((4_000_000,2,3),(4_000_000,2,4),(4_000_000,2,5),(4_000_000,60,100)):
    t=broom(pre,a,l); h=struct.pack('<8I',0xfeedfacf,0x100000c,0,6,1,16,0,0)+struct.pack('<4I',0x80000033,16,4096,len(t))
    p=f'{tmp}/broom'; open(p,'wb').write(h.ljust(4096,b'\0')+t); print('trie',len(t),'would give',a*l,'names,',a*l*(pre+2),'bytes:',run(p)[:2])
