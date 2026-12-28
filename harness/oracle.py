"""Ask Ghidra's own decompiler what a function looks like at any pass, or which rules fired.

    python3 -I harness/oracle.py FIXTURE.xml FUNCTION raw [ACTION ...]    # state before heritage, or after the first run of each ACTION
    python3 -I harness/oracle.py FIXTURE.xml FUNCTION trace               # every rule and action that changed the function
    python3 -I harness/oracle.py FIXTURE.xml FUNCTION c                   # final C

The fixture's own script runs up to the first `decompile` of FUNCTION, so its prototypes and types apply.
Build the judge once with harness/oracle_build.sh.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
JUDGE = ROOT / 'build/oracle/decomp'
GHIDRA = os.environ.get('GHIDRA_HOME', '/Applications/ghidra_12.0.3')
# oracle_build.sh adds the Toy processor to a private copy of the tree, made of links.
HOME = str(JUDGE.parent / 'home') if (JUDGE.parent / 'home').is_dir() else GHIDRA
FIXTURES = Path(GHIDRA) / 'Ghidra/Features/Decompiler/src/decompile/datatests'


def setup(fixture, function):
    """The fixture's commands up to and including the load of FUNCTION."""
    kept, here = [], False
    for com in ET.parse(fixture).iter('com'):
        words = (com.text or '').split()
        if not words:
            continue
        load = words[0] in ('lo', 'load') and len(words) == 3 and words[1] in ('fu', 'function')
        if words[0].startswith('dec') and len(words) == 1:
            if here:
                return kept
            continue
        # `map function ADDRESS NAME` selects the function too, unless it has no code.
        mapped = words[:1] == ['map'] and len(words) == 4 and words[1] in ('fun', 'function')
        if mapped:
            here = words[3] == function
        if load:
            here = words[2] == function
            if not here:
                continue
        if words[0] not in ('print', 'quit'):
            kept.append(' '.join(words))
    raise SystemExit(f'{Path(fixture).name} never decompiles {function}')


def run(fixture, function, commands):
    fixture = Path(fixture)
    if not fixture.exists():
        fixture = FIXTURES / fixture
    script = [f'load test file {fixture}', *setup(fixture, function), *commands, 'quit']
    # Files, not pipes: pipes deadlock when several threads start the judge at once.
    with tempfile.TemporaryFile('w+') as commands_in, tempfile.TemporaryFile('w+', errors='replace') as out:
        commands_in.write('\n'.join(script) + '\n')
        commands_in.seek(0)
        subprocess.run([JUDGE], stdin=commands_in, stdout=out, stderr=subprocess.DEVNULL,
                       timeout=30, env=dict(os.environ, SLEIGHHOME=HOME))
        out.seek(0)
        text = out.read()
    parts, name = [], None
    for line in text.splitlines():
        if line.startswith('[decomp]> '):
            name = line[10:]
            parts.append((name, []))
        elif parts:
            parts[-1][1].append(line)
    return parts


def following(fixture, function, action):
    """The pass that runs right after ACTION, as PARENT:NAME. `break action` is no use here: it only
    stops when the pass counted a change, and heritage never counts one."""
    listed = [line for name, lines in run(fixture, function, ['list action']) if name == 'list action' for line in lines]
    rows, path = [], []
    for line in listed:
        m = re.match(r'(\s*\d+ (?:repeat| {6})[ !]*?)(\w+)\s*$', line)
        if m:
            depth = len(m[1])
            if depth % 5 != 2:  # rules are indented apart from actions; they belong to the pool above
                depth = next(d for d, name in reversed(path) if d % 5 == 2) + 5
            path = [row for row in path if row[0] < depth] + [(depth, m[2])]
            rows.append([name for _, name in path])
    want = action.split(':')
    found = [i for i, row in enumerate(rows) if row[-len(want):] == want]
    if not found:
        raise SystemExit(f'No pass named {action}')
    here = rows[found[0]]
    for row in rows[found[0] + 1:]:
        if len(row) < len(here):
            break
        if len(row) == len(here):
            return ':'.join(row[-2:])
    raise SystemExit(f'{action} is the last pass of {here[-2]}, so the pass after it depends on the loop')


def main():
    if len(sys.argv) < 4 or sys.argv[3] not in ('raw', 'trace', 'c'):
        raise SystemExit(__doc__)
    fixture, function, mode, *actions = sys.argv[1:]
    if mode == 'c':
        commands = ['decompile', 'print C']
    elif mode == 'trace':
        commands = ['trace enable', 'trace address', 'decompile']
    else:
        stops = ['mainloop:heritage'] if not actions else [following(fixture, function, a) for a in actions]
        commands = []
        for i, stop in enumerate(stops):
            commands += [f'break start {stop}', 'continue' if i else 'decompile', 'print raw']
    parts = run(fixture, function, commands)[-len(commands) - 1:-1]
    if [name for name, _ in parts] != commands:
        raise SystemExit('The judge did not run every command')
    stop = None
    for name, lines in parts:
        if name.startswith('break start '):
            stop = name[12:]
        elif stop and name in ('decompile', 'continue') and not any(
                re.search(rf'^Break at (?:.*:)?{stop} start$', line) for line in lines):
            raise SystemExit(f'The judge never stopped before {stop}: ' + ' '.join(lines))
        if name == {'c': 'print C', 'trace': 'decompile', 'raw': 'print raw'}[mode]:
            print('\n'.join(lines))


if __name__ == '__main__':
    main()
