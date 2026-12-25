"""refs_diff.py BW_XREFS GHIDRA_REFS [N [END]]: compare references by instruction and by function.
Ghidra types a tail jump as a call and often puts an address on the instruction that uses it, so jumps out of a
function count as calls here, and data references are also compared as (function, address) pairs."""
import sys,collections
g=collections.defaultdict(set); o=collections.defaultdict(set); body={}; ents=set(); jumps=set(); skipped=0; end=int(sys.argv[4],16) if len(sys.argv)>4 else 0
for l in open(sys.argv[2]):
    e,a,t,k=l.split(); a=int(a,16); t=int(t,16); e=int(e,16); body[a]=e; ents.add(e)
    if 'COMPUTED' in k: continue
    if end and t>=end: skipped+=1; continue  # Ghidra's own block for external symbols
    if 'CALL' in k: g['call'].add((a,t))
    elif 'JUMP' in k: jumps.add((e,a,t))
    else: g['data'].add((a,t))
for e,a,t in jumps:
    if t in ents and t!=e: g['call'].add((a,t))
for l in open(sys.argv[1]):
    t=l.split(); a=int(t[0],16); to=int(t[2],16)
    o['call' if t[1] in('call','jump') else 'data'].add((a,to))
n=int(sys.argv[3]) if len(sys.argv)>3 else 0
# Only instructions Ghidra places in a function with at least one reference of its own can be mapped back.
import bisect
E=sorted(ents)
def fn(a): i=bisect.bisect(E,a)-1; return E[i] if i>=0 else 0
for k in('call','data'):
    for how in(('instruction',) if k=='call' else ('instruction','function')):
        A,B=(o[k],g[k]) if how=='instruction' else ({(fn(a),t) for a,t in o[k]},{(fn(a),t) for a,t in g[k]})
        x=A-B; y=B-A
        print(' ',k,'by',how,'ours',len(A),'ghidra',len(B),'both',len(A&B),'only ours',len(x),'only ghidra',len(y))
        if n and (how=='function' or k=='call'):
            for nm,z in(('ours',x),('ghidra',y)): print('     ',nm,[('%x'%a,'%x'%t) for a,t in sorted(z)[::max(1,len(z)//n)]][:n])
if skipped: print('  left out, in the block Ghidra makes for external symbols:',skipped)
