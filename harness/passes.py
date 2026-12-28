"""Count how often each pass of Ghidra's decompiler changes a function in its own fixtures.

    python3 -I harness/passes.py [--write docs/run/passes.json]

This is the list the engine port works through. Needs build/oracle/decomp (harness/oracle_build.sh).
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import oracle  # noqa: E402


def functions():
    for path in sorted(oracle.FIXTURES.glob('*.xml')):
        current, seen = None, set()
        for com in ET.parse(path).iter('com'):
            words = (com.text or '').split()
            if len(words) == 3 and words[0] in ('lo', 'load'):
                current = words[2]
            if len(words) == 4 and words[0] == 'map' and words[1] in ('fun', 'function'):
                current = words[3]
            if len(words) == 1 and words[0].startswith('dec') and current and current not in seen:
                seen.add(current)
                yield path.name, current


def trace(item):
    parts = oracle.run(*item, ['trace enable', 'trace address', 'decompile'])
    text = '\n'.join(line for name, lines in parts if name == 'decompile' for line in lines)
    return re.findall(r'^DEBUG \d+: (\w+)', text, re.M)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--write', type=Path)
    args = p.parse_args()
    items = list(functions())
    steps, reach = Counter(), Counter()
    with ThreadPoolExecutor(6) as pool:
        runs = list(pool.map(trace, items))
    for names in runs:
        steps.update(names)
        reach.update(set(names))
    listed = oracle.run('divopt.xml', 'divoptu', ['list action'])
    lines = [line for name, part in listed if name == 'list action' for line in part]
    known = {m[1] for line in lines if (m := re.match(r'\s*\d+[\s!]*([a-z]\w*)\s*$', line))}
    report = dict(functions=len(items), untraced=[list(i) for i, r in zip(items, runs) if not r],
                  steps=sum(steps.values()), listed=len(known), firing=len(steps),
                  passes=[dict(name=n, steps=c, functions=reach[n]) for n, c in steps.most_common()],
                  never_fire=sorted(known - set(steps)))
    if args.write:
        args.write.write_text(json.dumps(report, indent=1) + '\n')
    print({k: v for k, v in report.items() if k not in ('passes', 'never_fire')})


if __name__ == '__main__':
    main()
