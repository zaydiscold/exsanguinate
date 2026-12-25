"""Damages the delay-load directory, the headers or the length of PE files and runs the reader on them.
usage: delay_mutate.py PROGRAM COUNT SEED FILE..."""
import random, struct, subprocess, sys, tempfile, os, re, collections, resource
prog,count,seed=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]); files=sys.argv[4:]; R=random.Random(seed)
def spots(b):
    pe=struct.unpack_from('<I',b,60)[0]; opt=pe+24; wide=struct.unpack_from('<H',b,opt)[0]==0x20b
    d=opt+(112 if wide else 96)+13*8; rva,size=struct.unpack_from('<II',b,d)
    n=struct.unpack_from('<H',b,pe+6)[0]; tab=opt+struct.unpack_from('<H',b,pe+20)[0]; off=None
    def f(r):
        for i in range(n):
            vs,va,rs,ro=struct.unpack_from('<IIII',b,tab+i*40+8)
            if va<=r<va+max(vs,rs): return r-va+ro
    o=f(rva); names=f(struct.unpack_from('<I',b,o+4)[0]); int_=f(struct.unpack_from('<I',b,o+16)[0])
    return [(pe,opt+240+n*40-pe),(d,8),(d,8),(o,64),(o,64),(o,64),(names,20),(int_,40)]
c=collections.Counter()
data=[open(f,'rb').read() for f in files]
with tempfile.TemporaryDirectory() as t:
    done=0
    while done<count:
        batch=[]
        for k in range(200):
            b=bytearray(R.choice(data)); s=spots(b)
            if R.random()<.15: b=b[:R.randrange(64,len(b))]
            for _ in range(R.choice([1,1,2,4])):
                at,n=R.choice(s); at+=R.randrange(n)
                v=R.choice([0,1,0x7f,0x80,0xff,R.randrange(256)])
                for q in range(R.choice([1,1,4])):
                    if at+q<len(b): b[at+q]=v
            p=f'{t}/{k}'; open(p,'wb').write(b); batch.append(p)
        r=subprocess.run([prog,'imports',*batch],capture_output=True,timeout=60)
        if r.returncode:
            i=r.stdout.count(b'FILE '); print('CRASH',r.returncode,r.stderr[-300:],i); open('/tmp/x','wb') if 0 else None; c['crash']+=1
        for blk in r.stdout.split(b'FILE ')[1:]:
            h=blk.split(b'\n',1)[0]
            c['refused by parse_pe' if h.endswith(b' none') else 'delay directory refused' if b'DELAY none' in blk else 'read']+=1
        done+=200
print(done,dict(c),'peak MB',resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss/1e6)
