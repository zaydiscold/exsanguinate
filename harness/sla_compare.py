"""Compares `sang sweep` with Ghidra's own engine (`slajudge`) on random bytes, for every processor setup.

sla_compare.py SANG SLAJUDGE LANGS.tsv [BYTES] [SEED] [FILTER] [CODE_FILE]   one process at a time, nothing kept on disk
"""
import collections, os, random, subprocess, sys, tempfile
sang, judge, langs = sys.argv[1:4]
size = int(sys.argv[4]) if len(sys.argv) > 4 else 4000
seed = int(sys.argv[5]) if len(sys.argv) > 5 else 1
want = sys.argv[6] if len(sys.argv) > 6 else ''
real = open(sys.argv[7], 'rb').read() if len(sys.argv) > 7 else None   # real code in place of random bytes
modes = os.environ.get('MODES')   # also set every context field of the language to a random value
def run(cmd):
    try: p = subprocess.run(cmd, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired: return 'timeout', b'', b''
    return p.returncode, p.stdout, p.stderr
same = differ = refused = lines = insns = bad = 0
status = collections.Counter()
with tempfile.TemporaryDirectory() as d:
    code = os.path.join(d, 'code')
    for n, row in enumerate(open(langs)):
        sla, ctx, name = row.rstrip('\n').split('\t')
        if want not in name: continue
        rng = random.Random(f'{seed}/{name}')
        open(code, 'wb').write(real[:size] if real else rng.randbytes(size))
        tail = ctx.split()
        if modes:
            rc, fields, diag = run([sang, 'fields', sla])
            if rc:
                raise SystemExit(f'{name}: context fields failed: {diag[:200]!r}')
            for f in fields.decode().split('\n'):
                if f: k, top = f.split(); tail.append(f'{k}={rng.randrange(int(top) + 1)}')
        rj, a, ej = run([judge, sla, code, '4096', 'sweep', *tail])
        rs, b, es = run([sang, 'sweep', sla, code, '4096', *tail])
        if rj != 0 or rs != 0:
            refused += 1; print('REFUSED', name, rj, ej.decode('latin1').strip()[:150], '|', rs, es.decode('latin1').strip()[:150]); continue
        la, lb = a.split(b'\n'), b.split(b'\n')
        lines += len(la) - 1
        for x in la:
            if x in (b' unimpl', b' bad', b' error'): status[x.decode().strip()] += 1
            elif x.endswith(b' bad'): bad += 1
            elif x and x[:1] != b' ': insns += 1
        if a == b and a: same += 1; continue
        differ += 1
        k = next((i for i, (x, y) in enumerate(zip(la, lb)) if x != y), min(len(la), len(lb)))
        head = next((la[i] for i in range(min(k, len(la) - 1), -1, -1) if la[i][:1] != b' '), b'')
        print('DIFF', name, ' '.join(tail) if modes else '', 'line', k, '\n   at   ', head.decode('latin1'), '\n   judge', (la + [b'<end>'])[k].decode('latin1'), '\n   ours ', (lb + [b'<end>'])[k].decode('latin1'))
print(f'same {same} differ {differ} refused {refused}; judge printed {lines} lines, {insns} instructions, {bad} undecodable places, no p-code: {dict(status)}')
if not same or differ or refused:
    raise SystemExit(1)
