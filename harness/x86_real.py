"""Straight-line listing of real x86-64 code: bw x86-raw against llvm-objdump, compared address by address.
usage: x86_real.py BW FILE...   (Mach-O files with an x86_64 slice, or ELF objects)"""
import sys, os, re, struct, subprocess, tempfile, collections
from concurrent.futures import ThreadPoolExecutor
LL='/opt/homebrew/opt/llvm/bin/'; bw=sys.argv[1]
def text_of(path):
    b=open(path,'rb').read()
    if b[:4]==b'\xca\xfe\xba\xbe':
        for i in range(struct.unpack('>I',b[4:8])[0]):
            cpu,_,off,size,_=struct.unpack('>5I',b[8+20*i:28+20*i])
            if cpu==0x1000007: b=b[off:off+size]; break
        else: return b''
    if b[:4]==b'\xcf\xfa\xed\xfe' and struct.unpack('<I',b[4:8])[0]==0x1000007:
        p=32
        for _ in range(struct.unpack('<I',b[16:20])[0]):
            c,s=struct.unpack('<II',b[p:p+8])
            if c==0x19:
                for k in range(struct.unpack('<I',b[p+64:p+68])[0]):
                    q=p+72+80*k
                    if b[q:q+16].rstrip(b'\0')==b'__text':
                        size,off=struct.unpack('<QI',b[q+40:q+52]); return b[off:off+size]
            p+=s
        return b''
    if b[:4]==b'\x7fELF' and struct.unpack('<H',b[18:20])[0]==62:
        so=struct.unpack('<Q',b[40:48])[0]; n=struct.unpack('<H',b[60:62])[0]; out=b''
        for i in range(n):
            h=struct.unpack('<IIQQQQIIQQ',b[so+64*i:so+64*i+64])
            if h[1]==1 and h[2]&4: out+=b[h[4]:h[4]+h[5]]
        return out
    return b''
pre={'lock','rep','repne','data16','addr32','rex64','cs','ds','es','ss','fs','gs','notrack'}
def one(path):
    code=text_of(path)
    if not code: return path,0,0,{},0,0
    d=tempfile.mkdtemp(prefix='x86r_'); open(d+'/t.bin','wb').write(code)
    subprocess.run([LL+'llvm-mc','-triple=x86_64-linux-gnu','-filetype=obj','-o',d+'/t.o'],input=f'.text\nx:\n.incbin "{d}/t.bin"\n'.encode(),check=True)
    ll=subprocess.run([LL+'llvm-objdump','-d','-z','--no-show-raw-insn','--x86-asm-syntax=intel',d+'/t.o'],capture_output=True,text=True).stdout
    us=subprocess.run([bw,'x86-raw',d+'/t.bin'],capture_output=True,text=True)
    if us.returncode: sys.exit(f'{path}: bw failed {us.returncode} {us.stderr[-300:]}')
    for f in os.listdir(d): os.unlink(d+'/'+f)
    os.rmdir(d)
    T={}; hold=None
    for line in ll.split('\n'):
        p=line.split('\t'); a=p[0].strip()
        if len(p)<2 or not re.fullmatch('[0-9a-f]+:',a): continue
        t=re.sub(r'\s+',' ',re.sub(r' <[^>]*>$','',' '.join(p[1:]).split(' #')[0].strip())); a=int(a[:-1],16)
        if hold: a,t=hold[0],hold[1]+' '+t; hold=None
        if t.split(' ')[-1] in pre and ' '.join(t.split(' ')[:-1]) in pre|{''}: hold=(a,t); continue
        T[a]=t
    O={}
    for line in us.stdout.split('\n'):
        if line: a,t=line.split(' ',1); O[int(a,16)]=t
    unk=sum(t=='<unknown>' for t in T.values()); T={a:t for a,t in T.items() if t!='<unknown>'}
    off=sum(a not in O for a in T)   # inside data, where the two sweeps are out of step
    same=sum(O.get(a)==t for a,t in T.items()); bad=collections.defaultdict(list)
    for a,t in T.items():
        o=O.get(a)
        if o is not None and o!=t: bad[((o or '-').split(' ')[0],t.split(' ')[0])].append((code[a:a+12].hex(),o,t))
    return path,len(T),same,bad,unk,off
tot=same=files=unk=off=0; allbad=collections.defaultdict(list)
with ThreadPoolExecutor(4) as ex:
    for path,n,s,bad,u,f in ex.map(one,sys.argv[2:]):
        files+=n>0; tot+=n; same+=s; unk+=u; off+=f
        for k,v in bad.items(): allbad[k]+=v
print(f'{files} files, {tot} instructions, {same} identical, {tot-same-off} DIFFERENT, {off} not lined up (data between functions), {unk} places LLVM cannot decode')
for k,v in sorted(allbad.items(),key=lambda kv:-len(kv[1]))[:int(os.environ.get('TOP','40'))]:
    print(f'{len(v):6} {v[0][0]}  ours: {str(v[0][1]):50} llvm: {v[0][2]}')
