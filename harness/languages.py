"""languages.py: one line per processor file and default setting: SLA<tab>name=value name=value ... , from Ghidra's own .ldefs and .pspec."""
import glob, os, re
G = '/Applications/ghidra_12.0.3/Ghidra/Processors'
def attrs(s): return dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', s))
def text(p): return re.sub(r'<!--.*?-->', '', open(p, errors='replace').read(), flags=re.S)
seen = {}
for f in sorted(glob.glob(G + '/*/data/languages/*.ldefs')):
    d = os.path.dirname(f)
    for m in re.finditer(r'<language\b(.*?)>', text(f), re.S):
        a = attrs(m.group(1))
        c = []
        t = text(os.path.join(d, a['processorspec']))
        for cs in re.finditer(r'<context_set\b[^>]*>(.*?)</context_set>', t, re.S):
            for s in re.finditer(r'<set\b([^>]*)/?>', cs.group(1)):
                b = attrs(s.group(1)); c.append('%s=%s' % (b['name'], b['val']))
        seen.setdefault((os.path.join(d, a['slafile']), ' '.join(c)), a['id'])
have = {k[0] for k in seen}
for s in sorted(glob.glob(G + '/*/data/languages/*.sla')):
    if s not in have: seen[(s, '')] = 'unused'
for (s, c), i in sorted(seen.items()): print(s, c, i, sep='\t')
