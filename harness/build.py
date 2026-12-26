"""Build one native Sanguinate executable from a local Blood source tree."""
import argparse
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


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
    p.add_argument('blood_tree', type=Path)
    p.add_argument('--compiler', default='blood-dev-head')
    p.add_argument('--output', type=Path, default=ROOT / 'build/sanguinate')
    p.add_argument('--test', action='store_true')
    p.add_argument('--lint', action='store_true')
    p.add_argument('--pgo', action='store_true', help='Train with samples/scalar.c before linking the release')
    p.add_argument('--processors', type=Path, default=Path('/Applications/ghidra_12.0.3/Ghidra/Processors'))
    args = p.parse_args()
    work = ROOT / 'build/workspace'
    stage(args.blood_tree.resolve(), work)
    env = dict(os.environ, BLOOD_DB=str(Path.home() / '.cache/sanguinate/blood-store'), BLOOD_OFFLINE='1',
               BLOOD_JOBS='2', BLOOD_NO_VERDICT_CACHE='1')
    compiler = shutil.which(args.compiler)
    if not compiler:
        p.error('Specify a Blood compiler with --compiler')
    def run(*argv):
        subprocess.run([str(Path(compiler).resolve()), *argv], cwd=work, env=env, check=True)
    run('--version')
    if args.lint:
        run('lint', 'apps/sang/', 'pkg/sleigh/', 'apps/bw/divopt.blood', 'apps/bw/sweep.blood', 'apps/bw/callback.blood')
    if args.test:
        run('test', 'apps/sang/', 'pkg/sleigh/', 'apps/bw/', 'pkg/binfmt/')
    dest = args.output.absolute()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        binary = Path(tmp) / 'sanguinate'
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
        os.replace(binary, dest)
    if dest.name == 'sanguinate':
        alias = dest.with_name('sang')
        if not alias.exists() and not alias.is_symlink():
            alias.symlink_to(dest.name)
    print(dest)


if __name__ == '__main__':
    main()
