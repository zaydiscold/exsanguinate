"""trie_diff.py PROGRAM LIST: every exported name of every arm64 (or only) slice against Apple's dyld_info and nm."""
import sys,subprocess,re,collections
from concurrent.futures import ThreadPoolExecutor
prog=sys.argv[1]; files=[l.strip() for l in open(sys.argv[2]) if l.strip()]
run=lambda *a:subprocess.run(a,capture_output=True).stdout.decode('utf8','replace').split('\n')
def one(f):
    o=run(prog,'--names',f); ours={k:collections.Counter(l[len(k)+1:] for l in o if l.startswith(k+' ')) for k in ('trie','symtab')}
    ref=[k for k in ours if any(re.search(rf' {k} None',l) for l in o[:1]+o[-3:])]
    if len(o)<2: return f,None
    arch=next((a for a in subprocess.run(['lipo','-archs',f],capture_output=True).stdout.decode().split() if a.startswith('arm64')),None)   # the slice the program picks
    a=['-arch',arch] if arch else []
    d=collections.Counter()
    for l in run('dyld_info',*a,'-exports',f):
        m=re.match(r'\s+(?:0x[0-9A-Fa-f]+|\[re-export\])\s+(\S.*)$',l)
        if m: d[re.sub(r'( \[[^\]]*\]| \((?:from|re-export).*\))+$','',m[1])]+=1
    n=collections.Counter(l for l in run('nm',*a,'-gUj',f) if l and not l.endswith(':'))
    return f,ref,sum(d.values()),sum((d&ours['trie']).values()),sum(ours['trie'].values()),sum(n.values()),sum((n&ours['symtab']).values()),sum(ours['symtab'].values()),list((d-ours['trie'])+(ours['trie']-d))[:2],list((n-ours['symtab'])+(ours['symtab']-n))[:2]
T=[0]*6; bad=k=0
with ThreadPoolExecutor(5) as x:
    for r in x.map(one,files):
        if r[1] is None: continue
        k+=1; T=[p+q for p,q in zip(T,r[2:8])]
        if r[1] or r[2]!=r[3] or r[3]!=r[4] or r[5]!=r[6] or r[6]!=r[7]:
            bad+=1
            if bad<15: print(r[0].split('/')[-1],r[1:])
print('files',k,'with a difference',bad,'| dyld_info names, same, ours',T[:3],'| nm names, same, ours',T[3:])
