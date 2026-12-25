"""starts_truth.py FILE OUT: the functions of an unstripped ELF, from LLVM: function symbols in .text, plus every
address in .text that a direct call goes to (private functions have no symbol)."""
import sys,subprocess,re
L='/opt/homebrew/opt/llvm/bin/'; run=lambda *a: subprocess.run([L+a[0],*a[1:]],capture_output=True,text=True,check=True).stdout
f=sys.argv[1]
m=re.search(r'\] \.text\s+PROGBITS\s+(\w+)\s+\w+\s+(\w+)',run('llvm-readelf','-SW',f)); lo=int(m[1],16); hi=lo+int(m[2],16)
s={int(t[1],16) for t in map(str.split,run('llvm-readelf','-sW',f).splitlines()) if len(t)>7 and t[3]=='FUNC' and t[6]!='UND'}
c={int(x,16) for x in re.findall(r'\t(?:call|callq|bl)\t0x([0-9a-f]+)',run('llvm-objdump','-d','--no-show-raw-insn','-j','.text','--x86-asm-syntax=intel',f))}
c={x for x in c if lo<=x<hi}; print(f.split('/')[-1],'symbols',len(s),'called without a symbol',len(c-s))
open(sys.argv[2],'w').write(''.join('%x\n'%x for x in sorted(s|c)))
