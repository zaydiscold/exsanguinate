"""versus.py BW FILE...: time and peak memory of whole-file commands against the LLVM tool that does the same work, output discarded."""
import subprocess,sys,os
L='/opt/homebrew/opt/llvm/bin/'
def m(a,n=3):
    r=[]
    for _ in range(n):
        q=subprocess.run(['/usr/bin/time','-l',*a],stdout=open('/dev/null','w'),stderr=subprocess.PIPE); e=q.stderr.decode('utf8','replace').splitlines()
        r.append((next(float(l.split()[2]) for l in e if ' real ' in l),next(int(l.split()[0]) for l in e if 'maximum resident' in l)/1e6,q.returncode))
    return '%.2f s user, %4.0f MB'%min(r)[:2]+('' if min(r)[2]==0 else ' exit %d'%min(r)[2])
bw=sys.argv[1]
for f in sys.argv[2:]:
    print(os.path.basename(f)[:40],round(os.path.getsize(f)/1e6),'MB'); mac=open(f,'rb').read(4)!=b'\x7fELF'
    for lab,a,b in (('disassemble',[bw,'disasm',f],[L+'llvm-objdump','-d','--no-show-raw-insn',f]),('names',[bw,'symbols',f],[L+'llvm-nm','-gU',f] if mac else [L+'llvm-readelf','-s','-r','-W',f]),('strings',[bw,'strings',f],[L+'llvm-strings','-n','4',f])):
        print('  %-12s bw %s | llvm %s'%(lab,m(a),m(b)),flush=True)
