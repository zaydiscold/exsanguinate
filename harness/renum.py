"""renum.py BW_OLD BW_NEW LIST WORKERS COMMAND...: compares outputs with value numbers (v123, %123) replaced by order of appearance in each function."""
import sys,subprocess,re
from concurrent.futures import ThreadPoolExecutor
o,n,lst,w,*cmds=sys.argv[1:]
def norm(b):
    out=[]
    for part in re.split(rb'\n(?=\S)',b):
        m={}; out.append(re.sub(rb'\b(v|%)(\d+)\b|%(\d+)',lambda x:b'#%d'%m.setdefault(x.group(2) or x.group(3),len(m)),part))
    return b'\n'.join(out)
def one(j):
    c,f=j; a,b=[subprocess.run([x,c,f],capture_output=True) for x in (o,n)]
    if (a.returncode,a.stdout)==(b.returncode,b.stdout): return 'same',c,f,0
    x,y=norm(a.stdout).split(b'\n'),norm(b.stdout).split(b'\n')
    return ('renumbered' if x==y else 'DIFF'),c,f,sum(p!=q for p,q in zip(x,y))+abs(len(x)-len(y))
R=list(ThreadPoolExecutor(int(w)).map(one,[(c,f) for f in open(lst).read().split('\n') if f for c in cmds]))
for k in ('same','renumbered','DIFF'): print(k,sum(r[0]==k for r in R))
for r in [r for r in R if r[0]=='DIFF'][:12]: print(*r)
