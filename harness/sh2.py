import sys; sys.argv=[sys.argv[0]]+sys.argv[1:]
def grab(p,a,ours):
    out=[];on=False
    for l in open(p):
        t=l.split()
        if t[0] in('F','function'):
            on=int(t[1],16)==a; continue
        if on: out.append(' '.join(x[2:] if x.startswith('0x') else x for x in t))
    return set(out)
f=sys.argv[1]
for a in sys.argv[2:]:
    x=int(a,16); o=grab('fz/cfg.'+f,x,1); g=grab('fz/gb_%s.txt'%f,x,0)
    import re
    g2={re.sub(r':\w+','',l):l for l in g}
    print('==',a); [print('  ours  ',l) for l in sorted(o) if l not in g2][:0]
    for l in sorted(o): 
        if ' '.join([*l.split()[:2],*sorted(l.split()[2:])]) not in {' '.join([*k.split()[:2],*sorted(k.split()[2:])]) for k in g2}: print('  ours  ',l)
    for k,l in sorted(g2.items()):
        if ' '.join([*k.split()[:2],*sorted(k.split()[2:])]) not in {' '.join([*m.split()[:2],*sorted(m.split()[2:])]) for m in o}: print('  ghidra',l)
