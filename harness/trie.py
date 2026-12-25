"""trie.py FILE...: size, nodes, depth, names and name bytes of each slice's export trie, read independently of pkg/binfmt."""
import sys,struct,mmap,os
def uleb(b,p):
    r=s=0
    while True:
        c=b[p]; p+=1; r|=(c&127)<<s; s+=7
        if c<128: return r,p
def slices(b):
    m,=struct.unpack_from('>I',b,0)
    if m==0xcafebabe:
        n,=struct.unpack_from('>I',b,4)
        for i in range(min(n,20)):
            c,_,o,s,_=struct.unpack_from('>5I',b,8+20*i); yield c,o,s
    else: yield struct.unpack_from('<I',b,4)[0],0,len(b)
def walk(t):
    st=[(0,0,0)]; nodes=deep=names=out=longest=chain=0; seen=set()
    while st:
        o,d,l=st.pop()
        if o in seen: return 'shared node'
        seen.add(o); nodes+=1; deep=max(deep,d); z,p=uleb(t,o)
        if z: names+=1; out+=l; longest=max(longest,l)
        p+=z; k=t[p]; p+=1
        for _ in range(k):
            e=t.index(0,p) if isinstance(t,bytes) else t.find(b'\0',p); n=e-p; c,p=uleb(t,e+1); st.append((c,d+1,l+n))
    return dict(trie=len(t),nodes=nodes,depth=deep,names=names,name_bytes=out,longest=longest,ratio=round(out/len(t),1))
for f in sys.argv[1:]:
    with open(f,'rb') as h:
        b=mmap.mmap(h.fileno(),0,access=mmap.ACCESS_READ)
        for c,o,s in slices(b):
            if b[o:o+4]!=b'\xcf\xfa\xed\xfe': continue
            n,=struct.unpack_from('<I',b,o+16); p=o+32; r=None
            for _ in range(n):
                k,z=struct.unpack_from('<II',b,p)
                if k==0x80000033: r=struct.unpack_from('<II',b,p+8)
                if k in(0x22,0x80000022): r=struct.unpack_from('<II',b,p+40)
                p+=z
            if r and r[1]: print(os.path.basename(f),{0x1000007:'x86_64',0x100000c:'arm64'}.get(c,hex(c)),walk(b[o+r[0]:o+r[0]+r[1]]))
