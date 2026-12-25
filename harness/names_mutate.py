"""names_mutate.py BW LIST COUNT SEED: change a few characters in real mangled names; the tool must not crash, and what it still reads is compared with LLVM."""
import sys,random,subprocess
bw,lst,n,seed=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4]); r=random.Random(seed)
src=[l for l in open(lst,'rb').read().split(b'\n') if l]; A=b'NZISTEKLPROFAMDXJCcvijbmhsad0123456789_BUlt'
out=[]
for _ in range(n):
    b=bytearray(r.choice(src))
    for _ in range(r.choice([1,1,2,4])):
        k=r.randrange(3); at=r.randrange(2,len(b))
        if k==0: b[at]=r.choice(A)
        elif k==1: b.insert(at,r.choice(A))
        elif len(b)>4: del b[at]
    out.append(bytes(b))
p='fz/mutnames.txt'; open(p,'wb').write(b'\n'.join(out)+b'\n')
sys.argv=['x',bw,p,'6']; exec(open('harness/names_diff.py').read())
