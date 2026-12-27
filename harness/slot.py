"""Machine-wide slot queue so parallel worktrees share the Mac's compilers and Ghidra.

    python3 harness/slot.py blood -- COMMAND ...    # at most SANGUINATE_BLOOD_SLOTS (4) at once
    python3 harness/slot.py ghidra -- COMMAND ...   # at most SANGUINATE_GHIDRA_SLOTS (2) at once

A slot is a directory holding the owner's pid. A slot whose owner died is reclaimed.
"""
import contextlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

BASE = Path.home() / '.cache/sanguinate/slots'
LIMITS = {'blood': 4, 'ghidra': 2}


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@contextlib.contextmanager
def slot(kind, timeout=5400):
    key = f'SANGUINATE_{kind.upper()}_SLOTS'
    n = int(os.environ.get('EX' + key, os.environ.get(key, LIMITS.get(kind, 2))))
    if n < 1:
        raise ValueError('The slot count must be positive')
    root = BASE / kind
    root.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    announced = False
    while True:
        for i in range(n):
            d = root / str(i)
            try:
                d.mkdir()
            except FileExistsError:
                try:
                    pid = int((d / 'pid').read_text())
                except (OSError, ValueError):
                    try:
                        age = time.time() - d.stat().st_mtime
                    except FileNotFoundError:
                        continue
                    if age > 30:
                        shutil.rmtree(d, ignore_errors=True)
                    continue
                if not _alive(pid):
                    shutil.rmtree(d, ignore_errors=True)
                continue
            (d / 'pid').write_text(str(os.getpid()))
            try:
                yield
            finally:
                shutil.rmtree(d, ignore_errors=True)
            return
        if not announced:
            print(f'[slot] waiting for a free {kind} slot ({n} in use)', file=sys.stderr, flush=True)
            announced = True
        if time.monotonic() - start > timeout:
            raise SystemExit(f'[slot] gave up waiting for a {kind} slot after {timeout}s')
        time.sleep(1)


def main():
    if len(sys.argv) < 4 or sys.argv[2] != '--':
        raise SystemExit(__doc__)
    with slot(sys.argv[1]):
        sys.exit(subprocess.call(sys.argv[3:]))


if __name__ == '__main__':
    main()
