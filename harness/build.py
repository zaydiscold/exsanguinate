"""Build one native Exsanguinate executable from a local Blood source tree."""
import argparse
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'harness'))
from slot import slot  # noqa: E402

REVISION = 'c537862fb4387f676f8c5e5ebb939e36bf36c0c2'
TOOLCHAINS = Path.home() / '.blood/sanguinate-dev'
DEFAULT_TREE = Path(os.environ.get('BLOOD_TREE', TOOLCHAINS / REVISION)).expanduser()
SHARED_STORE = Path.home() / '.cache/sanguinate/blood-store'


def private_store():
    """Use an independent store per checkout. A local APFS seed is optional."""
    key = hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]
    default = SHARED_STORE.parent / 'stores' / f'{ROOT.name}-{key}'
    override = os.environ.get('EXSANGUINATE_STORE') or os.environ.get('SANGUINATE_STORE')
    store = Path(override or default).expanduser().resolve()
    if ROOT == store or ROOT in store.parents:
        raise SystemExit('Blood requires a cache outside the project. Change EXSANGUINATE_STORE.')
    if store.is_dir():
        return store
    store.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == 'darwin' and SHARED_STORE.is_dir() and not override:
        with tempfile.TemporaryDirectory(dir=store.parent) as tmp:
            seed = Path(tmp) / 'seed'
            result = subprocess.run(['cp', '-c', '-R', SHARED_STORE, seed], stderr=subprocess.PIPE)
            if result.returncode == 0:
                try:
                    seed.rename(store)
                except OSError:
                    if not store.is_dir():
                        raise
            else:
                print('Cache clone unavailable. Starting with an empty store.', file=sys.stderr)
    store.mkdir(exist_ok=True)
    return store


def install_aliases(dest):
    """Migrate the old build/sang -> sanguinate layout without discarding a custom file."""
    legacy = dest.with_name('sanguinate')
    short = dest.with_name('sang')
    for alias in (legacy, short):
        if alias.is_symlink():
            target = alias.readlink()
            if target == Path(dest.name) or (alias == short and target == Path(legacy.name)):
                continue
        elif not alias.exists():
            continue
        elif (alias == legacy and short.is_symlink() and short.readlink() == Path(legacy.name)
              and legacy.is_file() and os.access(legacy, os.X_OK)):
            backup = legacy.with_suffix('.previous')
            if backup.exists() or backup.is_symlink():
                raise SystemExit(f'Cannot back up {legacy}. Move {backup} aside and retry.')
            os.link(legacy, backup)
            continue
        raise SystemExit(f'Cannot install compatibility alias over {alias}. Move it aside and retry.')
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        for alias in (legacy, short):
            link = Path(tmp) / alias.name
            link.symlink_to(dest.name)
            link.replace(alias)


def stage(blood, work):
    if work.is_symlink() or (work.exists() and not (work / '.sanguinate').is_file()):
        raise SystemExit(f"Refusing to overlay an unrelated workspace at {work}")
    work.mkdir(parents=True, exist_ok=True)
    (work / '.sanguinate').touch()
    (work / 'workspace.blood').write_text('Workspace { members: ["std", "pkg/*", "apps/*"] }\n')
    for name in ('std', 'pkg/binfmt', 'pkg/xml', 'pkg/regex', 'pkg/verify',
                 'pkg/sleigh', 'apps/bw', 'apps/sang'):
        target = work / name
        target.mkdir(parents=True, exist_ok=True)
        # Reconcile the small, private build tree. Ignore removed modules on the next build.
        sources = {}
        for base in (blood, ROOT / 'source'):
            if name in ('pkg/sleigh', 'apps/bw', 'apps/sang') and base == blood:
                continue
            for p in (base / name).rglob('*.blood'):
                sources[p.relative_to(base / name)] = p
        if Path('package.blood') not in sources:
            raise SystemExit(f'Missing package {name} under {blood}')
        for p in target.rglob('*.blood'):
            if p.relative_to(target) not in sources:
                p.unlink()
        for rel, src in sources.items():
            dest = target / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists() or src.read_bytes() != dest.read_bytes():
                shutil.copy2(src, dest)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('blood_tree', type=Path, nargs='?', default=DEFAULT_TREE)
    pinned = TOOLCHAINS / f'blood-{REVISION}'
    p.add_argument('--compiler', default=os.environ.get('BLOOD_COMPILER',
                   str(pinned) if pinned.is_file() else 'blood-dev-head'))
    p.add_argument('--output', type=Path, default=ROOT / 'build/exsanguinate')
    p.add_argument('--test', action='store_true')
    p.add_argument('--lint', action='store_true')
    p.add_argument('--pgo', action='store_true', help='Train with samples/scalar.c before linking the release')
    p.add_argument('--processors', type=Path, default=Path('/Applications/ghidra_12.0.3/Ghidra/Processors'))
    args = p.parse_args()
    if not (args.blood_tree / 'std/package.blood').is_file():
        p.error('Pass a Blood source tree or run python3 -I harness/bootstrap.py first')
    compiler = shutil.which(args.compiler)
    if not compiler:
        p.error('Specify a Blood compiler with --compiler or run python3 -I harness/bootstrap.py')
    work = ROOT / 'build/workspace'
    stage(args.blood_tree.resolve(), work)
    env = dict(os.environ, BLOOD_DB=str(private_store()), BLOOD_OFFLINE='1',
               BLOOD_JOBS='2', BLOOD_NO_VERDICT_CACHE='1')
    def run(*argv):
        with slot('blood'):
            subprocess.run([str(Path(compiler).resolve()), *argv], cwd=work, env=env, check=True)
    run('--version')
    if args.lint:
        run('lint', 'apps/sang/', 'pkg/sleigh/', 'apps/bw/divopt.blood', 'apps/bw/sweep.blood', 'apps/bw/callback.blood')
    if args.test:
        run('test', 'apps/sang/', 'pkg/sleigh/', 'apps/bw/', 'pkg/binfmt/')
    dest = args.output.absolute()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        binary = Path(tmp) / 'exsanguinate'
        flags = []
        if args.pgo:
            train = runpy.run_path(str(ROOT / 'harness/train.py'))['train']
            instrumented = Path(tmp) / 'instrumented'
            flags = ['--opt', '3', '--pgo']
            run('build', 'sang.main', '--release', *flags, f'generate={tmp}', '-o', instrumented)
            profile = train(instrumented, Path(tmp), args.processors.resolve())
            flags.append(f'use={profile}')
        run('build', 'sang.main', '--release', *flags, '-o', binary)
        subprocess.run([binary, '--help'], check=True, capture_output=True)
        if dest.name == 'exsanguinate':
            install_aliases(dest)
        os.replace(binary, dest)
    print(dest)


if __name__ == '__main__':
    main()
