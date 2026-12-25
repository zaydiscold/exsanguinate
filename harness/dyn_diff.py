"""Compares pkg/binfmt's dynamic section, glibc versions and PE imports with llvm-readelf / llvm-readobj.
usage: dyn_diff.py PROGRAM ROOT..."""
import subprocess, sys, os, re, collections
from concurrent.futures import ThreadPoolExecutor
prog=sys.argv[1]; B='/opt/homebrew/opt/llvm/bin/'
files=[os.path.join(d,f) for r in sys.argv[2:] for d,_,fs in os.walk(r) for f in fs if not os.path.islink(os.path.join(d,f))]
def run(*a): 
    r=subprocess.run(a,capture_output=True); return r.returncode,r.stdout.decode('utf8','replace')
def one(p):
    m=open(p,'rb').read(5)
    if m[:4]==b'\x7fELF' and m[4]==2:
        rc,o=run(prog,'dyn',p)
        if rc: return p,'elf crash',rc
        L=o.split('\n')
        if L[0].endswith(' none'): return p,'elf refused',''
        _,j=run(B+'llvm-readelf','-d','-V',p)
        need=re.findall(r'\(NEEDED\)\s+Shared library: \[(.*?)\]',j); so=re.findall(r'\(SONAME\)\s+Library soname: \[(.*?)\]',j)
        vs=re.findall(r'Name: (GLIBC_\S+)\s+Flags',j)
        hasdyn='Dynamic section at offset' in j
        a=([l[2:] for l in L if l.startswith('N ')],[l[2:] for l in L if l.startswith('S ')])
        bad=[]
        if 'D none' in L:
            if hasdyn: bad.append('dynamic None')
        elif a!=(need,so): bad.append(('needed',a,need,so))
        ours=[l[2:] for l in L if l.startswith('V ')]
        if 'G none' in L:
            if 'Version needs section' in j: bad.append('glibc None')
        elif ours!=[v[6:] for v in vs]: bad.append(('glibc',ours[:4],vs[:4],len(ours),len(vs)))
        return p,('elf same' if not bad else 'elf differs'),bad
    if m[:2]==b'MZ':
        rc,o=run(prog,'imports',p)
        if rc: return p,'pe crash',rc
        L=o.split('\n')
        if L[0].endswith(' none'): return p,'pe refused',''
        _,j=run(B+'llvm-readobj','--coff-imports',p)
        ours=[]; late=[]
        for l in L[1:]:
            if l.startswith('L '): ours.append((l[2:],[],[]))
            elif l.startswith('F '): ours[-1][1].append(l[2:])
            elif l.startswith('O '): ours[-1][2].append(int(l[2:]))
            elif l.startswith('DL '): late.append((l[3:],[],[]))
            elif l.startswith('DF '): late[-1][1].append(l[3:])
            elif l.startswith('DO '): late[-1][2].append(int(l[3:]))
            elif l.startswith('DELAY'): late.append('None')
        th=[]; jl=[]
        for blk in re.split(r'\n(?=(?:Delay)?Import \{)',j):
            blk=blk.lstrip('\n'); d=blk.startswith('DelayImport {')
            if not d and not blk.startswith('Import {'):
                i=blk.find('\nImport {'); 
                if i<0: continue
                blk=blk[i+1:]
            n=re.search(r'Name: (.*)',blk).group(1)
            fs=re.findall(r'Symbol: (.*) \((\d+)\)',blk)
            (jl if d else th).append((n,[a for a,_ in fs if a],[int(b) for a,b in fs if not a]))
        return p,('pe same' if (ours,late)==(th,jl) else 'pe differs'),(len(ours),len(th),late[:1],jl[:1],[(a,b) for a,b in zip(ours,th) if a!=b][:1]),len(jl),sum(len(a[1])+len(a[2]) for a in jl)
    return p,'other',''
with ThreadPoolExecutor(4) as ex: rs=list(ex.map(one,files))
print(dict(collections.Counter(r[1] for r in rs)))
print('delay-loaded: files',sum(1 for r in rs if len(r)>3 and r[3]),'DLLs',sum(r[3] for r in rs if len(r)>3),'symbols',sum(r[4] for r in rs if len(r)>3))
sh=collections.Counter()
for r in rs:
    if not r[1].endswith('same') and r[1]!='other' and sh[r[1]]<8: sh[r[1]]+=1; print(r[1],os.path.basename(r[0]),str(r[2])[:300])
