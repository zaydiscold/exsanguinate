"""Differential test: bw x86-slots against llvm-objdump (Intel syntax), 16 random bytes per slot.
usage: x86_diff.py BW SEED COUNT [--plant N]"""
import sys, os, re, subprocess, collections, tempfile, random
bw, seed, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
plant = int(sys.argv[sys.argv.index('--plant')+1]) if '--plant' in sys.argv else 0
LL='/opt/homebrew/opt/llvm/bin/'; rng = random.Random(seed)
def slot():
    b = bytearray(); r = rng.random()
    if r < .12: b.append(0x66)
    elif r < .2: b.append(0xF3)
    elif r < .27: b.append(0xF2)
    elif r < .29: b.append(rng.choice([0x64,0x65,0x67]))
    k = rng.random()
    if k < .2:   # VEX
        b.clear()
        if k < .08: b += bytes([0xC5, rng.getrandbits(8)])
        else: b += bytes([0xC4, (rng.getrandbits(3)<<5)|rng.choice([1,2,2,3,3]), rng.getrandbits(8)])
        if rng.random() < .5: b[-1] |= 0x78
        b.append(rng.getrandbits(8))
    else:
        if rng.random() < .45: b.append(0x40|rng.getrandbits(4))
        if k < .6: b.append(rng.choice([x for x in range(256) if x not in (0x26,0x2e,0x36,0x3e,0x64,0x65,0x66,0x67,0xf0,0xf2,0xf3,0x62,0xc4,0xc5,0x0f) and not 0x40<=x<0x50]))
        elif k < .85: b += bytes([0x0F, rng.getrandbits(8)])
        elif k < .94: b += bytes([0x0F,0x38, rng.getrandbits(8)])
        else: b += bytes([0x0F,0x3A, rng.getrandbits(8)])
    while len(b) < 16: b.append(rng.getrandbits(8))
    return bytes(b[:16])
slots = [slot() for _ in range(count)]
d = tempfile.mkdtemp(prefix=f'x86_{seed}_')
open(d+'/s.bin','wb').write(b''.join(slots))
with open(d+'/s.s','w') as f:
    f.write('.text\n'+''.join(f's{i}:\n.byte {",".join(map(str,b))}\n' for i,b in enumerate(slots)))
subprocess.run([LL+'llvm-mc','-triple=x86_64-linux-gnu','-filetype=obj',d+'/s.s','-o',d+'/s.o'],check=True)
p1 = subprocess.Popen([bw,'x86-slots',d+'/s.bin'],stdout=open(d+'/bw.txt','wb'))
subprocess.run([LL+'llvm-objdump','-d','-z','--x86-asm-syntax=intel','--mattr=+avx2,+fma,+bmi,+bmi2',d+'/s.o'],stdout=open(d+'/ll.txt','wb'),stderr=subprocess.DEVNULL,check=True)
if p1.wait(): sys.exit(f'bw failed {p1.returncode}')
ours = open(d+'/bw.txt').read().split('\n')[:-1]
theirs = {}; cur = None
pre = {'lock','rep','repne','repe','data16','addr32','rex64','cs','ds','es','ss','fs','gs','notrack','xacquire','xrelease'}
for line in open(d+'/ll.txt'):
    m = re.match(r'^[0-9a-f]+ <s(\d+)>:', line)
    if m: cur = int(m[1]); theirs[cur] = [0,'']; continue
    if cur is None: continue
    p = line.rstrip('\n').split('\t')
    if len(p) < 2 or ':' not in p[0]: continue
    raw = p[0].split(':')[1].split(); text = ' '.join(x.strip() for x in p[1:]).split(' #')[0].strip()
    text = re.sub(r' <[^>]*>$','',text); text = re.sub(r'\s+',' ',text)
    e = theirs[cur]; e[0] += len(raw); e[1] = (e[1]+' '+text).strip()
    if text not in pre: cur = None
if len(ours) != count or len(theirs) != count: sys.exit(f'counts: ours {len(ours)} llvm {len(theirs)}')
for i in rng.sample(range(count), plant): ours[i] += '!'
odd = {'data16','addr32','rex64','cs','ds','es','ss','fs','gs','notrack','xacquire','xrelease'}
bad = collections.defaultdict(list); same = unk = prefix = n = lendiff = only = br66 = 0; extra = collections.defaultdict(list)
for i,o in enumerate(ours):
    l,t = o.split(' ',1); L,T = theirs[i]
    if '<unknown>' in T: T = '<unknown>'; L = 0
    if int(l)==L and t==T: same += T!='<unknown>'; unk += T=='<unknown>'; continue
    if T.split(' ')[0] in odd | {'rep','repne','repe'} and int(l) == L: prefix += 1; continue   # LLVM prints an unused prefix as its own word
    if T == '<unknown>' and l != '0': only += 1; extra[t.split(' ')[0]].append((slots[i].hex(), t)); continue   # we accept, LLVM refuses
    if re.match(r'(66|f[23])*66(66|f[23]|4.)*(0f8|e8|e9)', slots[i].hex()): br66 += 1; continue   # Intel ignores 66 on a near branch, AMD and LLVM do not
    n += 1; lendiff += int(l) != L and l != '0' and L != 0
    bad[(t.split(' ')[0], T.split(' ')[0], int(l)==L)].append((slots[i].hex(), l, t, L, T))
print(f'seed {seed}: {count} slots, {same} the same, {unk} invalid to both, {prefix} differ only in how an unused prefix prints, {only} only we accept, {br66} branches with a 66 prefix (Intel and AMD differ), {n} DIFFERENT ({lendiff} in length)')
for k,v in sorted(bad.items(), key=lambda kv:-len(kv[1]))[:int(os.environ.get('TOP','60'))]:
    h,l,t,L,T = v[0]; print(f'{len(v):5} {h[:22]}  ours: {l} {t:55} llvm: {L} {T}')
if os.environ.get('EXTRA'):
    for k,v in sorted(extra.items(), key=lambda kv:-len(kv[1]))[:int(os.environ['EXTRA'])]: print('only ours', len(v), k, v[0][0][:24], v[0][1])
for f in os.listdir(d): os.unlink(d+'/'+f)
os.rmdir(d)
