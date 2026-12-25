"""PE checksums: pkg/binfmt's verdict against a plain computation. usage: sum_diff.py PROGRAM ROOT..."""
import subprocess,sys,os,struct,collections
fs=[os.path.join(d,f) for r in sys.argv[2:] for d,_,x in os.walk(r) for f in x]; fs=[f for f in fs if open(f,'rb').read(2)==b'MZ']
c=collections.Counter()
for f in fs:
    b=open(f,'rb').read(); at=struct.unpack_from('<I',b,60)[0]+88; h=struct.unpack_from('<I',b,at)[0]
    z=bytearray(b); z[at:at+4]=bytes(4); z+=bytes(len(z)%2); t=sum(struct.unpack('<%dH'%(len(z)//2),z))
    while t>>16: t=(t&0xffff)+(t>>16)
    want=t+len(b)==h; o=subprocess.run([sys.argv[1],'sum',f],capture_output=True,text=True).stdout.split()
    c[('agree ' if (o[-1]=='true')==want and int(o[-2])==h else 'DIFFER ')+str(want)]+=1
print(dict(c))
