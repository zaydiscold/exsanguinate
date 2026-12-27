"""Install Exsanguinate's pinned development compiler without replacing the system Blood."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import REVISION, TOOLCHAINS, slot


def checkout(tree):
    if not tree.exists():
        with tempfile.TemporaryDirectory(dir=tree.parent) as tmp:
            repo = Path(tmp) / 'blood'
            subprocess.run(['git', 'init', '-q', repo], check=True)
            subprocess.run(['git', 'fetch', '-q', '--depth=1',
                            'https://github.com/anomalyco/blood.git', REVISION], cwd=repo, check=True)
            subprocess.run(['git', 'checkout', '-q', '--detach', REVISION], cwd=repo, check=True)
            repo.rename(tree)
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=tree, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain'], cwd=tree)
    if head != REVISION or dirty:
        raise SystemExit(f'Expected a clean Blood checkout at {REVISION} in {tree}. Left it unchanged.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', default='blood', help='Blood compiler to bootstrap with')
    parser.add_argument('--rebuild', action='store_true', help='Rebuild an existing pinned compiler')
    args = parser.parse_args()
    TOOLCHAINS.mkdir(parents=True, exist_ok=True)
    tree = TOOLCHAINS / REVISION
    compiler = TOOLCHAINS / f'blood-{REVISION}'
    checkout(tree)
    if args.rebuild or not compiler.exists():
        seed = shutil.which(args.seed)
        if not seed:
            parser.error('Install Blood or pass the path to a seed compiler with --seed')
        with tempfile.TemporaryDirectory(dir=TOOLCHAINS) as tmp:
            work = Path(tmp) / 'workspace'
            result = Path(tmp) / 'blood'
            subprocess.run(['sh', tree / 'tools/stage-bootstrap-ws.sh', work, tree], check=True)
            env = dict(os.environ, BLOOD_DB=str(Path(tmp) / 'store'), BLOOD_OFFLINE='1',
                       BLOOD_JOBS='2', BLOOD_NO_VERDICT_CACHE='1')
            with slot('blood'):
                subprocess.run([Path(seed).resolve(), 'build', '--release', 'blood.drive.main',
                                '-o', result], cwd=work, env=env, check=True)
            subprocess.run([result, '--version'], check=True)
            result.replace(compiler)
    else:
        subprocess.run([compiler, '--version'], check=True)
    print(f'Blood dev {REVISION}\n{compiler}')


if __name__ == '__main__':
    main()
