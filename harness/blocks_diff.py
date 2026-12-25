"""blocks_diff.py BW_CFG GHIDRA_BLOCKS: compare the basic blocks and edges of functions both tools have."""
import sys, collections
def ours(p):
    d={}
    for l in open(p):
        t=l.split()
        if t[0]=='function': cur=d[int(t[1],16)]={}
        else:
            a=[int(x,16) for x in t]
            if a[0]!=a[1]: cur[a[0]]=(a[1],a[2:])
    return d
def theirs(p):
    d={}
    for l in open(p):
        t=l.split()
        if t[0]=='F': cur=d[int(t[1],16)]={}
        else: cur[int(t[0],16)]=(int(t[1],16),[(int(x.split(':')[0],16),x.split(':')[1]) for x in t[2:]])
    return d
o,g=ours(sys.argv[1]),theirs(sys.argv[2])
def joined(d):
    """Join a block to the one after it when nothing else reaches that one: a cut at a label, not at a branch."""
    d={s:(e,list(n)) for s,(e,n) in d.items()}
    into=collections.Counter(x for e,n in d.values() for x in set(n))
    for s in sorted(d):
        while s in d and d[s][1]==[d[s][0]] and d[s][0] in d and into[d[s][0]]==1: e,n=d[s]; d[s]=d.pop(e)
    return d
for f in g:
    b=g[f]
    # An import stub: Ghidra records the pointer and the stub itself as the destination.
    g[f]={s:(e,[x for x,k in n if x in b and not (len(b)==1 and k=='COMPUTED_JUMP')]) for s,(e,n) in b.items()}
kinds=theirs(sys.argv[2])
o={f:joined(b) for f,b in o.items()}; g={f:joined(b) for f,b in g.items()}
both=[f for f in o if f in g]; same=0; why=collections.Counter(); ex=collections.defaultdict(list)
nb=0
for f in both:
    a,b=o[f],g[f]; nb+=len(b); inside=set(a)
    ea={(s,x) for s,(e,n) in a.items() for x in n}
    eb={(s,x) for s,(e,n) in b.items() for x in n}
    if {s:e for s,(e,_) in a.items()}=={s:e for s,(e,_) in b.items()} and ea=={(s,x) for s,x in eb}: same+=1; continue
    comp=any('COMPUTED' in k for _,(e,n) in kinds[f].items() for x,k in n)
    k='computed jump' if comp else 'only ghidra has blocks' if set(b)-set(a) and not set(a)-set(b) else 'only we have blocks' if set(a)-set(b) and not set(b)-set(a) else 'both differ' if set(a)!=set(b) else 'ends or edges'
    why[k]+=1; ex[k].append(f)
print('functions ours',len(o),'ghidra',len(g),'both',len(both),'identical',same,'blocks',nb,dict(why))
if len(sys.argv)>3:
    for k,v in ex.items(): print(k,[hex(x) for x in v[:int(sys.argv[3])]])
