#!/usr/bin/env python3
"""Compare two CLI builds on deterministic saved projects. Use --smoke under load."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
from statistics import median
import subprocess
import sys
import tempfile
import time

COMMANDS = {
    "compare": ["compare", "base.json", "target.json"],
    "transfer": ["transfer", "base.json", "target.json"],
    "graph": ["export-graph", "base.json", "dot"],
    "workbench": ["workbench", "base.json"],
    "batch": ["batch", "process", "out", "base.json", "target.json"],
}
SIDES = ("baseline", "candidate")
START = (0x401000, 0x601000)


def project(n, target):
    start = START[target]
    rows, comments, marks = [], [], []
    for i in range(n):
        address = start + 16 * i
        symbol = i % 4 == 0
        original = f"packet_{i}" if symbol else f"sub_{address:x}"
        value = i + (n if target and symbol else 0)
        row = {
            "address": hex(address), "end": hex(address + 16), "name": original, "named_by_file": symbol,
            "import": False, "complete": True, "bytes": f"{value:032x}",
            "c": f"int {original}(void) {{ return {value}; }}",
            "blocks": [{"start": hex(address), "end": hex(address + 16), "next": []}],
            "references": [{"kind": "call", "at": hex(address + 8),
                            "to": hex(start + 16 * ((i + 1) % n))}],
        }
        if not target and not symbol:
            row.update(name=f"parse_{i}", original_name=original)
        rows.append(row)
        if not target and i % 2:
            comments.append({"address": hex(address + 4), "type": "end-of-line",
                             "text": f"Check packet length for record {i}"})
        if not target and i % 8 == 2:
            marks.append({"address": hex(address + 8), "type": "Note",
                          "category": "Exsanguinate", "description": ""})
    data = {"bloodwork_project": 1, "format": "ELF64", "processor": "x86-64",
            "entry": hex(start), "functions": rows, "strings": [],
            "comments": comments, "bookmarks": marks}
    return json.dumps(data, separators=(",", ":")).encode() + b"\n"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def validate(name, files, inputs, n):
    out = files["stdout"]
    if name == "compare":
        data = json.loads(out)
        rows = data["matched"]
        check(len(rows) == n and not any(data[k] for k in ("added", "removed", "uncertain")),
              "unexpected match set")
        check(all(row["moved"] for row in rows) and sum(row["renamed"] for row in rows) == n * 3 // 4
              and sum(row["body"] == "changed" for row in rows) == n // 4, "wrong change counts")
    elif name == "transfer":
        result = json.loads(out)
        base = json.loads(inputs["base.json"])
        target = json.loads(inputs["target.json"])
        for row, saved in zip(target["functions"], base["functions"]):
            if "original_name" in saved:
                row.update(original_name=row["name"], name=saved["name"])
        check(result["functions"] == target["functions"], "wrong transferred functions")
        for key in ("comments", "bookmarks"):
            for row in base[key]:
                row["address"] = hex(int(row["address"], 16) + START[1] - START[0])
            check(result[key] == base[key], f"wrong transferred {key}")
    elif name == "graph":
        check(out.startswith(b"digraph") and out.count(b" -> ") == n, "wrong DOT edge count")
    elif name == "workbench":
        check(base64.b64encode(inputs["base.json"]) in out, "wrong embedded project")
    elif name == "batch":
        check(set(files) == {"stdout", "index.json", "index.html", "1.json", "1.html",
                             "2.json", "2.html"}, "unexpected batch output set")
        check(json.loads(out)["succeeded"] == 2 and out == files["index.json"]
              and base64.b64encode(out) in files["index.html"], "wrong batch index")
        for i, data in enumerate(inputs.values(), 1):
            check(files[f"{i}.json"] == data and base64.b64encode(data) in files[f"{i}.html"],
                  "wrong batch project")


def fingerprint(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def load_guard():
    check(os.getloadavg()[0] <= 30, "one-minute load exceeds 30, use --smoke")


def run(directory, binary, name, inputs, n, expected=None, timed=False):
    dest = directory / "out"
    if dest.exists():
        shutil.rmtree(dest)
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        sample = None
        if timed:
            load_guard()
            start = time.perf_counter_ns()
        child = subprocess.Popen([binary, *COMMANDS[name]], cwd=directory, stdout=stdout, stderr=stderr)
        try:
            if timed:
                _, status, usage = os.wait4(child.pid, 0)
                elapsed = time.perf_counter_ns() - start
                child.returncode = os.waitstatus_to_exitcode(status)
                load_guard()
                sample = {"wall_ns": elapsed,
                          "peak_rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)}
            else:
                child.wait(timeout=120)
        finally:
            if child.returncode is None:
                child.kill()
                child.wait()
        stderr.seek(0)
        error = stderr.read(1024)
        check(not child.returncode and not error, f"{binary} {name} exit {child.returncode} {error!r}")
        stdout.seek(0)
        files = {"stdout": stdout.read()}
    if dest.exists():
        files.update({p.name: p.read_bytes() for p in dest.iterdir()})
    hashes = {k: fingerprint(v) for k, v in sorted(files.items())}
    if expected is None:
        validate(name, files, inputs, n)
    else:
        different = [k for k in sorted(expected.keys() | hashes.keys()) if expected.get(k) != hashes.get(k)]
        check(not different, f"{name} output differs in {different}, no timings reported")
    return hashes, sample


def benchmark(args, directory):
    n = args.functions
    executables = dict(zip(SIDES, (args.baseline.resolve(), args.candidate.resolve())))
    binaries = {key: dict(fingerprint(p.read_bytes()), path=str(path))
                for (key, p), path in zip(executables.items(), (args.baseline, args.candidate))}
    inputs = {"base.json": project(n, False), "target.json": project(n, True)}
    for key, data in inputs.items():
        (directory / key).write_bytes(data)
    pairs = 0 if args.smoke else args.pairs
    report = {
        "mode": "smoke" if args.smoke else "timed", "binaries": binaries,
        "platform": [platform.system(), platform.release(), platform.machine()],
        "inputs": {key: fingerprint(data) for key, data in inputs.items()},
        "fixture": {"functions_per_project": n, "calls_per_project": n, "moved": n,
                    "changed_bodies": n // 4, "saved_names": n * 3 // 4,
                    "comments": n // 2, "bookmarks": n // 8},
        "pairs_per_workflow": pairs, "untimed_runs_per_binary_per_workflow": 1, "workflows": {},
    }
    # Check every workflow first. Output equality includes the batch index and all generated files.
    for name in args.workflows:
        expected = None
        for binary in executables.values():
            expected, _ = run(directory, binary, name, inputs, n, expected)
        report["workflows"][name] = {
            "command": COMMANDS[name], "input_bytes": sum(len(data) for path, data in inputs.items()
                                                         if path in COMMANDS[name]),
            "outputs": expected, "output_bytes": sum(v["bytes"] for v in expected.values()),
        }
    if pairs:
        report["measurement"] = ("Per CLI invocation, startup through exit including file I/O and stdout "
                                 "to a temporary file. Excludes fixture preparation, cleanup and checks. "
                                 "RSS is per child. Speedup is median of paired baseline/candidate wall times.")
        for name, result in report["workflows"].items():
            samples = result["pairs"] = []
            for i in range(pairs):
                order = SIDES if i % 2 == 0 else SIDES[::-1]
                pair = {"order": order}
                for side in order:
                    _, pair[side] = run(directory, executables[side], name, inputs, n,
                                        result["outputs"], timed=True)
                samples.append(pair)
            for side in SIDES:
                result[side] = {
                    "median_ms": median(p[side]["wall_ns"] for p in samples) / 1e6,
                    "median_peak_rss_bytes": median(p[side]["peak_rss_bytes"] for p in samples),
                }
            result["median_paired_speedup"] = median(
                p["baseline"]["wall_ns"] / p["candidate"]["wall_ns"] for p in samples)
    for path, data in inputs.items():
        check((directory / path).read_bytes() == data, f"{path} modified during run")
    for side, binary in executables.items():
        check(fingerprint(binary.read_bytes())["sha256"] == binaries[side]["sha256"],
              f"{side} binary changed during run")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--functions", type=int, default=4096, help="per project, multiple of 8")
    parser.add_argument("--pairs", type=int, default=8, help="even number of AB/BA pairs per workflow")
    parser.add_argument("--workflows", nargs="+", choices=COMMANDS, default=list(COMMANDS))
    parser.add_argument("--smoke", action="store_true", help="check outputs once per binary without measuring")
    parser.add_argument("--json", nargs="?", const="-", metavar="PATH", help="JSON report, default stdout")
    args = parser.parse_args()
    if not 8 <= args.functions <= 32768 or args.functions % 8:
        parser.error("--functions must be a multiple of 8 from 8 to 32768")
    if args.pairs < 2 or args.pairs % 2 or len(set(args.workflows)) != len(args.workflows):
        parser.error("use an even pair count >= 2 and distinct workflows")
    try:
        if not args.smoke:
            load_guard()
        with tempfile.TemporaryDirectory(prefix="workflow-bench-") as tmp:
            report = benchmark(args, Path(tmp))
        if args.json:
            text = json.dumps(report, indent=2) + "\n"
            if args.json == "-":
                print(text, end="")
                return
            path = Path(args.json)
            check(not path.exists() or not any(path.samefile(p) for p in (args.baseline, args.candidate)),
                  "report would overwrite an executable")
            path.write_text(text)
        print(f"{args.functions} functions/project, {report['pairs_per_workflow']} timed pairs/workflow")
        for name, row in report["workflows"].items():
            line = f"{name}: {row['output_bytes']} output bytes match"
            if not args.smoke:
                for side in SIDES:
                    m = row[side]
                    line += f", {side} median {m['median_ms']:.2f} ms, peak RSS {m['median_peak_rss_bytes']/2**20:.1f} MiB"
                line += f", median paired speedup {row['median_paired_speedup']:.3f}x"
            print(line)
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"workflow benchmark failed: {error}\n")


if __name__ == "__main__":
    main()
