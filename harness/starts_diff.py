"""starts_diff.py BW FILE TRUTH: function starts in a stripped file against the symbols it had before."""
import sys,subprocess,re
def text(f):
    m=re.search(r'\] \.text\s+PROGBITS\s+(\w+)\s+\w+\s+(\w+)',subprocess.run(['/opt/homebrew/opt/llvm/bin/llvm-readelf','-SW',f],capture_output=True,text=True).stdout); return int(m[1],16),int(m[1],16)+int(m[2],16)
t={int(x,16) for x in open(sys.argv[3])}
if sys.argv[1]=='-': o={int(l.split()[0],16)-0x100000 for l in open(sys.argv[2]) if l.split('\t')[4].strip()=='.text'}  # Ghidra loads these files 0x100000 higher
else: o={int(l.split()[0],16) for l in subprocess.run([sys.argv[1],'functions',sys.argv[2]],capture_output=True,text=True,check=True).stdout.splitlines()}
if sys.argv[1]!='-': lo,hi=text(sys.argv[2]); o={x for x in o if lo<=x<hi}  # import stubs do not count either way
print(sys.argv[2].split('/')[-1],'truth',len(t),'found',len(o),'right',len(o&t),'missed',len(t-o),'wrong',len(o-t)); print('  missed',[hex(x) for x in sorted(t-o)][:12]); print('  wrong',[hex(x) for x in sorted(o-t)][:12])
