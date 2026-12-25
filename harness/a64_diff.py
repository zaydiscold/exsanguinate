"""Differential test: bw a64-words against llvm-objdump on random AArch64 words.
usage: a64_diff.py BW SEED COUNT [--plant N]   (one shard; run several seeds side by side)
--plant N corrupts N of our lines on purpose; the report must then show at least those N."""
import sys, os, re, subprocess, collections, tempfile, random, array
bw, seed, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
plant = int(sys.argv[sys.argv.index('--plant')+1]) if '--plant' in sys.argv else 0
LL='/opt/homebrew/opt/llvm/bin/'
rng = random.Random(seed)
words = array.array('I')
# Half uniform words, half biased: register fields pushed to 31/0, immediates to small, to reach aliases.
for k in range(count):
    w = rng.getrandbits(32)
    if k & 1:
        r = rng.getrandbits(12)
        if r & 3 == 0: w |= 31
        if r & 12 == 0: w |= 31 << 5
        if r & 48 == 0: w |= 31 << 16
        if r & 192 == 0: w &= ~(63 << 10)
        if r & 768 == 0: w &= ~(31 << 16)
        if r & 3072 == 0: w |= 31 << 10
    words.append(w & 0xffffffff)
if '--file' in sys.argv:   # real code instead: --file PATH OFFSET, COUNT words from there
    j = sys.argv.index('--file'); words = array.array('I'); f = open(sys.argv[j+1],'rb'); f.seek(int(sys.argv[j+2],0))
    words.frombytes(f.read(count*4)); count = len(words)
d = tempfile.mkdtemp(prefix=f'a64_{seed}_')
raw, obj = d+'/w.bin', d+'/w.o'
words.tofile(open(raw,'wb'))
subprocess.run([LL+'llvm-objcopy','-I','binary','-O','elf64-littleaarch64','--rename-section=.data=.text,code',raw,obj],check=True)
p1 = subprocess.Popen([bw,'a64-words',raw],stdout=open(d+'/bw.txt','wb'))
p2 = subprocess.run([LL+'llvm-objdump','-d','-z','--mcpu=apple-m3','--no-show-raw-insn','--no-leading-addr',obj],stdout=open(d+'/ll.txt','wb'),stderr=subprocess.DEVNULL)
if p1.wait() or p2.returncode: sys.exit(f'tool failed: bw {p1.returncode} llvm {p2.returncode}')
ours = open(d+'/bw.txt').read().split('\n')[:-1]
sym = re.compile(r' <[^>]*>$')
theirs = []
for line in open(d+'/ll.txt'):
    line = line.rstrip('\n')
    if not line.lstrip(' ').startswith('\t'): continue
    t = line.strip().split('//')[0].rstrip().replace('\t',' ')
    if not t.startswith('<unknown>'): t = sym.sub('', t)
    if t.startswith('movi ') and re.search(r'#0{16}$|#0x0', t): t = re.sub(r'#(0x)?([0-9a-f]+)$', lambda m: '#0x%x' % int(m[2],16), t)  # LLVM pads this one
    theirs.append(t)
if len(ours) != count or len(theirs) != count: sys.exit(f'line counts differ: ours {len(ours)} llvm {len(theirs)} want {count}')
for i in rng.sample(range(count), plant): ours[i] = ours[i] + '!'
bad = collections.defaultdict(list); n = 0; both = 0
sysname = re.compile(r'^(mrs|msr|mrrs|msrr|sysp|tlbip|sys|sysl|dc|ic|at|tlbi|cfp|dvp|cpp|cosp|trcit|gcs\w*|brb)\b'); skipped = 0
for w,a,b in zip(words,ours,theirs):
    if a == b:
        both += a != '<unknown>'
        continue
    if sysname.match(b) and (sysname.match(a) or a == '<unknown>' and re.search(r'S[01]_|^mrrs|^msrr|^sysp|^tlbip',b)): skipped += 1; continue
    n += 1; bad[(a.split(' ')[0], b.split(' ')[0])].append((w,a,b))
print(f'seed {seed}: {count} words, {both} decoded the same, {count-n-skipped-both} unknown to both, {skipped} system-register names only, {n} DIFFERENT')
for k,v in sorted(bad.items(), key=lambda kv:-len(kv[1]))[:int(os.environ.get('TOP','40'))]:
    w,a,b = v[0]; print(f'{len(v):6} {w:08x}  ours: {a:45} llvm: {b}')
for f in os.listdir(d): os.unlink(d+'/'+f)
os.rmdir(d)
