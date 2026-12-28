"""Ask Ghidra's own decompiler what a function looks like at any pass, or which rules fired.

    python3 -I harness/oracle.py FIXTURE.xml FUNCTION raw [ACTION ...]    # state before heritage, or after each ACTION
    python3 -I harness/oracle.py FIXTURE.xml FUNCTION trace               # every rule and action that changed the function
    python3 -I harness/oracle.py FIXTURE.xml FUNCTION c                   # final C

The fixture's own script runs up to the first `decompile` of FUNCTION, so its prototypes and types apply.
Build the judge once with harness/oracle_build.sh.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
JUDGE = ROOT / 'build/oracle/decomp'
GHIDRA = os.environ.get('GHIDRA_HOME', '/Applications/ghidra_12.0.3')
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
                       timeout=30, env=dict(os.environ, SLEIGHHOME=GHIDRA))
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


def main():
    if len(sys.argv) < 4 or sys.argv[3] not in ('raw', 'trace', 'c'):
        raise SystemExit(__doc__)
    fixture, function, mode, *actions = sys.argv[1:]
    if mode == 'c':
        commands = ['decompile', 'print C']
    elif mode == 'trace':
        commands = ['trace enable', 'trace address', 'decompile']
    elif not actions:
        commands = ['break start heritage', 'decompile', 'print raw']
    else:
        commands = [f'break action {actions[0]}', 'decompile', 'print raw']
        for action in actions[1:]:
            commands += [f'break action {action}', 'continue', 'print raw']
    wanted = {'c': ('print C',), 'trace': ('decompile',), 'raw': ('print raw',)}[mode]
    seen = set(commands)
    for name, lines in run(fixture, function, commands):
        if name in wanted and name in seen:
            print('\n'.join(lines))


if __name__ == '__main__':
    main()
