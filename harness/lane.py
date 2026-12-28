"""Check, test or lint one library package in its own workspace, so parallel work cannot break it.

    python3 -I harness/lane.py PACKAGE check|test|lint [-- EXTRA BLOOD ARGUMENTS]
    python3 -I harness/lane.py PACKAGE run ENTRY OUTPUT      # release build of one entry point

PACKAGE is a folder of source/pkg. Its dependencies are read from package.blood files. The package
gets a workspace in build/lanes/PACKAGE and a compiler store of its own, seeded by an APFS clone.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
import build  # noqa: E402
from slot import slot  # noqa: E402


def closure(name, tree):
    todo, found = [name], {}
    while todo:
        item = todo.pop()
        if item in found:
            continue
        for base in (ROOT / 'source/pkg', tree / 'pkg'):
            if (base / item / 'package.blood').is_file():
                found[item] = base / item
                break
        else:
            raise SystemExit(f'No package {item}')
        manifest = (found[item] / 'package.blood').read_text()
        todo += re.findall(r'Dep\s*\{\s*name:\s*"(\w+)"', manifest)
    return found


def sync(src, dest):
    dest.mkdir(parents=True, exist_ok=True)
    want = {p.relative_to(src): p for p in src.rglob('*.blood')}
    for p in dest.rglob('*.blood'):
        if p.relative_to(dest) not in want:
            p.unlink()
    for rel, p in want.items():
        q = dest / rel
        q.parent.mkdir(parents=True, exist_ok=True)
        if not q.exists() or q.read_bytes() != p.read_bytes():
            shutil.copy2(p, q)


def main():
    if len(sys.argv) < 3 or sys.argv[2] not in ('check', 'test', 'lint', 'run'):
        raise SystemExit(__doc__)
    name, action = sys.argv[1:3]
    extra = sys.argv[sys.argv.index('--') + 1:] if '--' in sys.argv else []
    revision = (build.TOOLCHAINS / 'current-revision').read_text().strip()
    tree, compiler = build.TOOLCHAINS / revision, build.TOOLCHAINS / f'blood-{revision}'
    work = ROOT / 'build/lanes' / name
    work.mkdir(parents=True, exist_ok=True)
    (work / 'workspace.blood').write_text('Workspace { members: ["std", "pkg/*"] }\n')
    sync(tree / 'std', work / 'std')
    packages = closure(name, tree)
    for old in (work / 'pkg').glob('*'):
        if old.name not in packages:
            shutil.rmtree(old)
    for item, src in packages.items():
        sync(src, work / 'pkg' / item)
    store = build.SHARED_STORE.parent / 'stores' / f'lane-{name}'
    if not store.is_dir():
        store.parent.mkdir(parents=True, exist_ok=True)
        if subprocess.run(['cp', '-c', '-R', build.SHARED_STORE, store], stderr=subprocess.DEVNULL).returncode:
            store.mkdir(exist_ok=True)
    env = dict(os.environ, BLOOD_DB=str(store), BLOOD_OFFLINE='1', BLOOD_JOBS='2')
    argv = [compiler, action, f'pkg/{name}/', *extra]
    if action == 'run':
        argv = [compiler, 'build', sys.argv[3], '--release', '-o', Path(sys.argv[4]).absolute()]
    with slot('blood'):
        sys.exit(subprocess.run([str(a) for a in argv], cwd=work, env=env).returncode)


if __name__ == '__main__':
    main()
