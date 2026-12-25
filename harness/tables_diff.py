"""tables_diff.py WORKDIR NAME...: jump tables Ghidra recovered against ours, by block end."""
import sys
W=sys.argv[1]
for f in sys.argv[2:]:
    ours={}
    for l in open(W+'/fz/cfg.'+f):
        t=l.split()
        if t[0]!='function': ours[int(t[1],16)]={int(x,16) for x in t[2:]}
    seen=set(); same=miss=diff=0; ex=[]
    for l in open(W+'/fz/gb_%s.txt'%f):
        t=l.split()
        if t[0]=='F': fn=t[1]; continue
        n={int(x.split(':')[0],16) for x in t[2:] if x.endswith(':COMPUTED_JUMP') and x.split(':')[0]!=t[0]}
        if len(n)>1 and t[1] not in seen:
            seen.add(t[1]); o=ours.get(int(t[1],16),set())
            if o==n: same+=1
            elif not o: miss+=1; ex.append(fn)
            else: diff+=1; ex.append(fn+'(%d/%d)'%(len(o),len(n)))
    print(f,'ghidra tables',len(seen),'same targets',same,'missed',miss,'different',diff,ex[:12])
