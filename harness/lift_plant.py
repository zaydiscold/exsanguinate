"""Corrupts one expected value in every record, so the checker must call every record it does not skip wrong."""
import struct, random, subprocess, sys
bw, path = sys.argv[1:3]
d = bytearray(open(path, 'rb').read()); random.seed(8); n = (len(d) // 8 - 3) // 137; x86 = struct.unpack_from('<Q', d, 16)[0]; full = 0
for i in range(n):
    o = 24 + i * 1096; c = struct.unpack_from('<Q', d, o + 99 * 8)[0]
    s = random.choice(list(range(16 if x86 else 31)) + list(range(32, 64 if x86 else 96)))
    if c >= 8: full += 1; continue
    struct.pack_into('<Q', d, o + 99 * 8, c + 1); struct.pack_into('<QQ', d, o + (100 + 2 * c) * 8, s, 0x1234567)
open(path + '.planted', 'wb').write(d)
w = subprocess.run([bw, 'lift-check', path + '.planted'], capture_output=True, text=True).stdout.splitlines()[-1].split()
print('records', n, 'planted', n - full, 'wrong', w[3], 'unknown', w[5], 'skipped', w[7], 'unexplained', n - full - int(w[3]) - int(w[5]) - int(w[7]))
