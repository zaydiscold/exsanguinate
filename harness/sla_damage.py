"""Feeds damaged processor files to `sang sweep`: each must be refused or run to the end, never trap or hang.

sla_damage.py SANG LANGS.tsv RUNS [SEED]
"""
import collections, os, random, re, subprocess, sys, tempfile, zlib
sang, langs, runs = sys.argv[1], sys.argv[2], int(sys.argv[3])
def values(b):
    """Where the bytes of numbers are in a packed file."""
    out, i = [], 0
    while i < len(b):
        tag = b[i]; i += 2 if tag & 0x20 else 1
        if tag >> 6 != 3: continue
        kind, n = b[i] >> 4, b[i] & 15; i += 1
        if kind in (1, 5): continue
        at = range(i, i + n); i += n
        if kind == 7:
            size = 0
            for k in at: size = size << 7 | b[k] & 127
            i += size
        else: out.extend(at)
    return out
rng = random.Random(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
files = sorted({l.split('\t')[0] for l in open(langs)}, key=os.path.getsize)[:70]
seen = collections.Counter()
with tempfile.TemporaryDirectory() as d:
    f, code = os.path.join(d, 'x.sla'), os.path.join(d, 'code')
    open(code, 'wb').write(rng.randbytes(3000))
    cache = {}
    for i in range(runs):
        path = rng.choice(files)
        if path not in cache: raw = open(path, 'rb').read(); body = bytearray(zlib.decompress(raw[4:])); cache[path] = raw[:4], body, values(body)
        head, body, numbers = cache[path]; body = bytearray(body)
        if i % 4:   # only numbers, so the file keeps its shape
            for _ in range(rng.choice((1, 3, 30))):
                k = rng.choice(numbers)
                body[k] = 0x80 | (rng.randrange(128) if rng.random() < .5 else body[k] + rng.choice((-1, 1))) & 127
        else:
          for _ in range(rng.choice((1, 1, 3, 20))):
            k = rng.randrange(len(body))
            how = rng.randrange(4)
            if how == 0: body[k] ^= 1 << rng.randrange(8)
            elif how == 1: body[k] = rng.randrange(256)
            elif how == 2: del body[k:k + rng.randrange(1, 9)]
            else: body[k:k] = rng.randbytes(rng.randrange(1, 5))
        if i % 4 == 0 and rng.random() < .1: del body[rng.randrange(len(body)):]
        open(f, 'wb').write(head + zlib.compress(bytes(body), 1))
        try: p = subprocess.run([sang, 'sweep', f, code, '4096'], capture_output=True, timeout=20)
        except subprocess.TimeoutExpired: seen['HANG'] += 1; print('HANG', path, i); open(f'damage-{i}.sla', 'wb').write(open(f, 'rb').read()); continue
        if p.returncode in (0, 1): seen['ran' if p.returncode == 0 else 'refused'] += 1; continue
        text = p.stderr.decode('latin1'); at = re.search(r'\S+\.blood:\d+(:\d+)?', text)
        key = (p.returncode, at[0] if at else text.strip()[:160])
        if not seen[key]: print(key, os.path.basename(path), text.strip()[:400]); open(f'damage-{i}.sla', 'wb').write(open(f, 'rb').read())
        seen[key] += 1
print(dict(seen))
