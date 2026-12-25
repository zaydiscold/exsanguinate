"""bw disasm FILE against llvm-objdump -d, every address. usage: listing_diff.py BW FILE"""
import sys,subprocess,re,collections
bw,f=sys.argv[1:3]; LL='/opt/homebrew/opt/llvm/bin/llvm-objdump'
kind=subprocess.run(['file','-b',f],capture_output=True,text=True).stdout
arm='arm64' in kind or 'aarch64' in kind
o={}
for l in subprocess.run([bw,'disasm',f],capture_output=True,text=True,check=True).stdout.splitlines():
    m=re.match(r'0x([0-9a-f]+)  (.*)',l)
    if m: o[int(m[1],16)]=m[2]
t={}
args=[LL,'-d','-z','--no-show-raw-insn']+(['--mattr=+all'] if arm else ['--x86-asm-syntax=intel'])
for l in subprocess.run(args+[f],capture_output=True,text=True).stdout.splitlines():
    p=l.lstrip(' ').split('\t'); a=p[0].strip()
    if len(p)<2 or not re.fullmatch('[0-9a-f]+:',a): continue
    t[int(a[:-1],16)]=re.sub(r'\s+',' ',re.sub(r' <[^>]*>$','',re.split(r' ##? .*|\s+; .*|\s+// ',' '.join(p[1:]))[0].strip()))
def apple(x):   # Mach-O listings put the vector shape on the mnemonic: add.8h v1, v1, v0
    m=re.match(r'([a-z0-9]+)\.([0-9]*[bhsdq]) (.*)',x)
    return m and m[1]+' '+re.sub(r'\bv(\d+)\b(?![.\[])',r'v\1.'+m[2],m[3]) or x
if 'Mach-O' in kind and arm: t={a:apple(x) for a,x in t.items()}
same=sum(re.sub(r'\s+',' ',o.get(a,''))==x for a,x in t.items()); D=collections.Counter(); X={}
for a,x in t.items():
    y=o.get(a)
    if y is None or re.sub(r'\s+',' ',y)!=x: k=(str(y).split(' ')[0],x.split(' ')[0]); D[k]+=1; X.setdefault(k,(hex(a),y,x))
print(f'{f}: llvm {len(t)} lines, ours {len(o)}, identical {same}')
for k,c in D.most_common(8): print('  ',c,X[k])
