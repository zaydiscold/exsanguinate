#!/usr/bin/env python3
"""Compare Blood checker diagnostics in a disposable std + copyprobe workspace."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

FIXTURE = Path(__file__).resolve().parents[1] / "docs/blood-copy/direct.blood"
TIMEOUT = 30
RSS_MIB = 1536


def sources():
    direct = FIXTURE.read_text()
    rhs = "v[i] = v[i - 1]"
    generic = "insert_at<T: std.Copy>(mut v: Vec<T>, at: u64, move x: T)"
    concrete = "insert_at(mut v: Vec<u64>, at: u64, move x: u64)"
    if direct.count(rhs + "\n") != 1 or direct.count(generic) != 1:
        raise ValueError("direct.blood no longer matches the control substitutions")
    return {"u64": direct.replace(generic, concrete),
            "clone": direct.replace(rhs, rhs + ".clone()"), "direct": direct}


def monitor(proc, deadline):
    # wait4 gives the OS high-water mark for this child, even on a fast exit.
    limit = None
    try:
        while True:
            pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
            if pid:
                proc.returncode = os.waitstatus_to_exitcode(status)
                unit = 2**20 if sys.platform == "darwin" else 1024
                peak = round(usage.ru_maxrss / unit, 2)
                return proc.returncode, peak, limit or ("rss" if peak >= RSS_MIB else None)
            if time.monotonic() >= deadline:
                limit = "timeout"
            else:
                rss = subprocess.run(["/bin/ps", "-o", "rss=", "-p", str(proc.pid)],
                                     capture_output=True, timeout=1)
                if rss.returncode == 0 and int(rss.stdout) >= RSS_MIB * 1024:
                    limit = "rss"
                elif rss.returncode not in (0, 1):
                    raise RuntimeError(rss.stderr.decode(errors="replace"))
            if limit:
                os.killpg(proc.pid, signal.SIGKILL)
            time.sleep(0.1)
    finally:
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()


def check(compiler, workspace, env):
    start = time.monotonic()
    with tempfile.TemporaryFile() as log:
        with subprocess.Popen([compiler, "check", "probe/main.blood", "--no-color"],
                              cwd=workspace, env=env, start_new_session=True,
                              stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT) as proc:
            code, peak, limit = monitor(proc, start + TIMEOUT)
        elapsed = round(time.monotonic() - start, 3)
        log.seek(0)
        output = log.read(16385)
    return dict(exit=code, seconds=elapsed, peak_mib=peak, limit=limit,
                output=output[:16384].decode(errors="replace"), truncated=len(output) > 16384)


def main():
    cases = sources()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--std", required=True, type=Path, help="matching checkout's std directory")
    parser.add_argument("--first", choices=cases, default="u64", help="case with an empty store")
    args = parser.parse_args()
    compiler = args.compiler.expanduser().resolve()
    std = args.std.expanduser().resolve()
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        parser.error(f"expected executable compiler at {compiler}")
    if std.name != "std" or not (std / "package.blood").is_file():
        parser.error(f"expected std/package.blood under {std.parent}")
    print(json.dumps(dict(compiler=str(compiler), std=str(std), timeout_s=TIMEOUT,
                          rss_limit_mib=RSS_MIB, jobs=1)), flush=True)
    with tempfile.TemporaryDirectory(prefix="blood-copy-") as tmp:
        root = Path(tmp).resolve()
        workspace = root / "ws"
        probe = workspace / "probe"
        probe.mkdir(parents=True)
        shutil.copytree(std, workspace / "std")
        (workspace / "workspace.blood").write_text('Workspace { members: ["std", "probe"] }\n')
        (probe / "package.blood").write_text('Package { name: "copyprobe", entry: "copyprobe.main" }\n')
        env = {k: v for k, v in os.environ.items() if not k.startswith("BLOOD_")}
        env.update(BLOOD_JOBS="1", BLOOD_THREADS="1", BLOOD_DAEMON="0",
                   BLOOD_TOOLCHAIN="local", BLOOD_OFFLINE="1", BLOOD_STD_STORE="0",
                   BLOOD_CACHE_DIR=str(root / "cache"), BLOOD_PKG_CACHE=str(root / "pkgs"))
        failed = False
        for index, case in enumerate([args.first] + [c for c in cases if c != args.first]):
            (probe / "main.blood").write_text(cases[case])
            for phase in ("cold" if index == 0 else "edit", "repeat"):
                result = check(compiler, workspace, env)
                print(json.dumps(dict(case=case, phase=phase, **result)), flush=True)
                if result["limit"] or result["exit"] not in (0, 1):
                    return 2
                failed |= result["exit"] != 0
        return int(failed)


if __name__ == "__main__":
    sys.exit(main())
