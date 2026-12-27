"""Exercise fresh, upgraded and conflicting CLI layouts and a slot release race."""
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import build
import slot


def aliases(folder, binary):
    dest = folder / 'exsanguinate'
    dest.symlink_to(binary)
    legacy, short = folder / 'sanguinate', folder / 'sang'
    legacy.write_text('previous release')
    legacy.chmod(0o755)
    short.symlink_to(legacy.name)
    build.install_aliases(dest)
    assert (folder / 'sanguinate.previous').read_text() == 'previous release'
    build.install_aliases(dest)
    for command in (legacy, short, dest):
        assert command.samefile(binary)
        help_text = subprocess.run([command, '--help'], check=True, capture_output=True).stderr
        assert b'usage: exsanguinate ' in help_text
    legacy.unlink()
    short.unlink()
    build.install_aliases(dest)
    assert legacy.samefile(binary) and short.samefile(binary)
    short.unlink()
    short.write_text('unrelated')
    try:
        build.install_aliases(dest)
    except SystemExit as error:
        assert 'compatibility alias' in str(error)
    else:
        raise AssertionError('Ignored an unrelated executable')
    assert short.read_text() == 'unrelated'


def contention(folder):
    root = folder / 'ghidra' / '0'
    root.mkdir(parents=True)
    original = Path.read_text

    def release_on_read(path, *args, **kwargs):
        if path == root / 'pid':
            root.rmdir()
        return original(path, *args, **kwargs)

    with patch.object(slot, 'BASE', folder), patch.object(Path, 'read_text', release_on_read), \
            patch.dict(os.environ, {'EXSANGUINATE_GHIDRA_SLOTS': '1'}):
        with slot.slot('ghidra', timeout=5):
            assert original(root / 'pid') == str(os.getpid())
        assert not root.exists()


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        aliases(Path(tmp), Path(sys.argv[1]).resolve())
        contention(Path(tmp))
    print('CLI aliases, upgrade backup, conflict handling and concurrent slot release passed')
