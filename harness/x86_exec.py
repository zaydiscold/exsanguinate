"""Runs x86-64 instructions in Unicorn, one at a time from a random state, and records what changed.
usage: x86_exec.py OUT SEED COUNT [RAW_CODE BW]   (instructions from a code file, otherwise random ones)"""
import random, struct, subprocess, sys
from unicorn import *
from unicorn.x86_const import *
out, seed, want = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
R = random.Random(seed)
BASE, SIZE, CODE = 0x10000000, 65536, 0x40000000
M = (1 << 64) - 1
def pattern(i):
    z = (i + 1) * 0x9E3779B97F4A7C15 & M; z = (z ^ z >> 30) * 0xBF58476D1CE4E5B9 & M; z = (z ^ z >> 27) * 0x94D049BB133111EB & M
    return z ^ z >> 31
PAT = struct.pack('<%dQ' % (SIZE // 8), *[pattern(i) for i in range(SIZE // 8)])
uc = Uc(UC_ARCH_X86, UC_MODE_64); uc.ctl_set_cpu_model(UC_CPU_X86_HASWELL)
uc.mem_map(BASE, SIZE); uc.mem_write(BASE, PAT); uc.mem_map(CODE, 1 << 25, UC_PROT_READ | UC_PROT_EXEC)  # read-only: four times a data pointer lands here
GPR = [UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI] + [UC_X86_REG_R8 + i for i in range(8)]
XMM = [UC_X86_REG_XMM0 + i for i in range(16)]
ALL = GPR + XMM + [UC_X86_REG_EFLAGS]
FL = [7, 6, 0, 11, 2]  # N Z C V P
def value():
    k = R.randrange(8)
    if k == 0: return R.randrange(256)
    if k == 1: return -R.randrange(256) & M
    if k == 2: return 1 << R.randrange(64)
    if k == 3: return (1 << R.randrange(64)) - 1
    if k == 4: return R.getrandbits(32)
    if k == 5: return R.choice([0, M, 1, 1 << 63, (1 << 63) - 1, 0x80000000, 0x7fffffff, 0xffffffff])
    return R.getrandbits(64)
def dbl():
    k = R.randrange(7)
    if k == 0: return struct.pack('<d', R.randrange(-512, 512))
    if k == 1: return struct.pack('<d', R.randrange(-300, 300) + 0.5)
    if k == 2: return struct.pack('<d', R.uniform(-1e10, 1e10))
    if k == 3: return struct.pack('<Q', R.choice([0, 1 << 63, 0x7ff << 52, 0xfff << 52, 0x7ff8 << 48, 1, 0x43e << 52, 0x41e << 52]))
    if k == 4: return struct.pack('<d', float(R.randrange(-2**63, 2**63)))
    return struct.pack('<Q', R.getrandbits(64))
def flt():
    k = R.randrange(6)
    if k == 0: v = struct.pack('<f', R.randrange(-512, 512))
    elif k == 1: v = struct.pack('<f', R.randrange(-300, 300) + 0.5)
    elif k == 2: v = struct.pack('<f', R.uniform(-1e10, 1e10))
    elif k == 3: v = struct.pack('<I', R.choice([0, 1 << 31, 0x7f800000, 0xff800000, 0x7fc00000, 1, 0x4f000000, 0x5f000000]))
    elif k == 4: v = struct.pack('<f', R.uniform(-1, 1))
    else: v = struct.pack('<I', R.getrandbits(32))
    return v + struct.pack('<I', R.getrandbits(32))
ONE = [o for o in range(0x40) if o & 7 < 6] + list(range(0x50, 0x60)) + [0x63, 0x68, 0x69, 0x6A, 0x6B] + list(range(0x70, 0x80)) + [0x80, 0x81, 0x83] * 3 + \
    list(range(0x84, 0x8C)) + [0x8D, 0x8F] + list(range(0x90, 0x9A)) + [0xA4, 0xA5, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD] + list(range(0xB0, 0xC0)) + \
    [0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3] * 3 + [0xC2, 0xC3, 0xC6, 0xC7, 0xC9, 0xE3, 0xE8, 0xE9, 0xEB, 0xF5, 0xF8, 0xF9] + [0xF6, 0xF7, 0xFE, 0xFF] * 4
TWO = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x28, 0x29, 0x2A, 0x2C, 0x2D, 0x2E, 0x2F, 0x51, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5C, 0x5D, 0x5E, 0x5F,
    0x6C, 0x6D, 0x6E, 0x6F, 0x7E, 0x7F, 0xD4, 0xD6, 0xDB, 0xDF, 0xEB, 0xEF, 0xFB] * 2 + list(range(0x40, 0x50)) + list(range(0x80, 0xA0)) + \
    [0xA3, 0xAB, 0xB3, 0xBB, 0xBA, 0xA4, 0xA5, 0xAC, 0xAD, 0xAF, 0xB0, 0xB1, 0xC0, 0xC1, 0xB6, 0xB7, 0xBE, 0xBF, 0xB8, 0xBC, 0xBD, 0xC3, 0x1F] * 3 + list(range(0xC8, 0xD0))
NOMOD = set(range(0x50, 0x60)) | set(range(0x70, 0x80)) | set(range(0x90, 0x9A)) | set(range(0xA4, 0xC0)) | {0x68, 0x6A, 0xC2, 0xC3, 0xC9, 0xE3, 0xE8, 0xE9, 0xEB, 0xF5, 0xF8, 0xF9} | {o for o in range(0x40) if o & 7 >= 4}
def make():
    b = b''; two = R.random() < 0.5
    pre = R.choice([b'', b'', b'', b'\x66', b'\xf2', b'\xf3']) if two else R.choice([b'', b'', b'', b'\x66'])
    b += pre
    if R.random() < 0.6: b += bytes([0x40 | R.randrange(16)])
    op = R.choice(TWO if two else ONE)
    if pre == b'\x66' and (two and 0x80 <= op < 0x90 or not two and op in (0xE8, 0xE9)): return make() # Intel and AMD differ
    b += b'\x0f' + bytes([op]) if two else bytes([op])
    if (not two and op not in NOMOD) or (two and not (0x80 <= op < 0x90 or 0xC8 <= op < 0xD0)):
        m = R.choice([0, 1, 2, 3, 3]); rm = R.randrange(8); b += bytes([m << 6 | R.randrange(8) << 3 | rm])
        if m < 3:
            s = 0
            if rm == 4: s = R.randrange(256); b += bytes([s])
            if m == 1: b += bytes([R.randrange(256)])
            elif m == 2 or m == 0 and (rm == 5 or rm == 4 and s & 7 == 5): b += struct.pack('<i', R.randrange(-600, 600))
    return b + bytes(R.getrandbits(8) for _ in range(8))
real = None
if len(sys.argv) > 4:
    raw = open(sys.argv[4], 'rb').read()
    at = [int(l.split()[0], 16) for l in subprocess.run([sys.argv[5], 'x86-raw', sys.argv[4]], capture_output=True, text=True).stdout.splitlines()]
    real = [raw[a:a + 15] for a in at if a + 16 < len(raw)]
f = open(out, 'wb'); f.write(struct.pack('<3Q', BASE, SIZE, 1))
done = tries = 0; queue = []; base = CODE + 0x1000
class Skip(Exception): pass
while done < want and tries < want * 12:
    tries += 1
    if not queue:  # a whole batch of code before any of it runs, so nothing stale is executed
        if base + 48 * 4000 > CODE + (1 << 25): base = CODE + 0x1000; uc.ctl_flush_tb()
        queue = [((R.choice(real) if real else make()) + b'\xcc' * 16)[:16] for _ in range(4000)]
        uc.mem_write(base, b''.join(c + b'\xcc' * 32 for c in queue)); pcs = [base + 48 * i for i in range(4000)]
        base += 48 * 4000; queue = list(zip(pcs, queue))
        uc.ctl_flush_tb()  # a jump seen earlier may have cached its target while it was still zero
    pc, code = queue.pop()
    x = [value() for _ in range(16)]
    for i in range(16):
        if R.random() < 0.45: x[i] = BASE + SIZE // 2 + R.randrange(-1024, 1024)
    x[4] = BASE + SIZE // 2 + 8 * R.randrange(-64, 64)
    if R.random() < 0.2: x[R.randrange(4)] = x[R.randrange(8)]
    v = [int.from_bytes((dbl if R.random() < 0.5 else flt)() + struct.pack('<Q', value()), 'little') for _ in range(16)]
    if R.random() < 0.15: v[R.randrange(16)] = v[R.randrange(16)]
    fl = R.getrandbits(5); ef = 2 | sum(1 << FL[i] for i in range(5) if fl >> i & 1)
    uc.reg_write_batch(list(zip(ALL, x + v + [ef])))
    try: uc.emu_start(pc, 0, count=1)
    except UcError:
        if bytes(uc.mem_read(BASE, SIZE)) != PAT: uc.mem_write(BASE, PAT)
        continue
    a = uc.reg_read_batch(ALL); rip = uc.reg_read(UC_X86_REG_RIP); mem = bytes(uc.mem_read(BASE, SIZE)); cells = []
    if rip == pc: # Unicorn sometimes returns without running the instruction
        if mem != PAT: uc.mem_write(BASE, PAT)
        continue
    if mem != PAT:
        for i in range(0, SIZE, 1024):
            if mem[i:i + 1024] != PAT[i:i + 1024]:
                for j in range(i, i + 1024, 8):
                    if mem[j:j + 8] != PAT[j:j + 8]: cells.append((BASE + j, int.from_bytes(mem[j:j + 8], 'little')))
        uc.mem_write(BASE, PAT)
    ch = [(i, a[i]) for i in range(16) if a[i] != x[i]]
    for i in range(16):
        n, o = a[16 + i], v[i]
        if n & M != o & M: ch.append((32 + 2 * i, n & M))
        if n >> 64 != o >> 64: ch.append((33 + 2 * i, n >> 64))
    for i in range(5):
        if (a[32] >> FL[i] & 1) != (fl >> i & 1): ch.append((96 + i, a[32] >> FL[i] & 1))
    if len(ch) > 8 or len(cells) > 8: continue
    rec = [0, pc] + x + [0] * 16
    for q in v: rec += [q & M, q >> 64]
    rec += [0] * 32 + [fl, len(ch)]
    for c in ch: rec += c
    rec += [0] * (116 - len(rec)) + [len(cells)]
    for c in cells: rec += c
    rec += [0] * (133 - len(rec)) + list(struct.unpack('<2Q', code)) + [rip, 0]
    f.write(struct.pack('<137Q', *rec)); done += 1
print('recorded', done, 'of', tries, file=sys.stderr)
