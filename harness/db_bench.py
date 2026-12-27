"""Compare packed db and tables reports with Ghidra on all 16 installed GDTs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import statistics
import subprocess
import sys
import tempfile
import time

HARNESS = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS))
from db_check import compare as compare_report, table_counts  # noqa: E402
from slot import slot  # noqa: E402


def identity(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return dict(bytes=path.stat().st_size, sha256=digest.hexdigest())


def load():
    current = os.getloadavg()[0]
    if current > 30:
        raise SystemExit(f"Host too busy for timing (1-minute load {current:.2f} > 30). "
                         "Use --check for an untimed comparison.")
    return current


def run_batch(commands, timed):
    """Capture child outputs to one file, keeping JSON parsing outside the clock."""
    def timeout(*_):
        raise TimeoutError(f"{commands[0][0]} batch exceeded 240 seconds")

    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        offsets = [0]
        peak = 0
        old = signal.signal(signal.SIGALRM, timeout)
        signal.alarm(240)
        try:
            if timed:
                before = load()
                start = time.perf_counter_ns()
            for command in commands:
                with subprocess.Popen(command, stdout=output, stderr=errors) as child:
                    try:
                        # Blocking wait4 avoids polling delay and /usr/bin/time startup per child.
                        _, status, usage = os.wait4(child.pid, 0)
                        child.returncode = os.waitstatus_to_exitcode(status)
                    except BaseException:
                        child.kill()
                        raise
                    if child.returncode:
                        errors.seek(0)
                        raise SystemExit(f"{command[0]} exited {child.returncode}: "
                                         f"{errors.read()[-2000:].decode(errors='replace')}")
                    if timed:
                        peak = max(peak, usage.ru_maxrss)
                offsets.append(output.tell())
            stats = None
            if timed:
                elapsed = time.perf_counter_ns() - start
                stats = dict(wall_ms=elapsed / 1e6, peak_rss_bytes=peak * (1 if sys.platform == "darwin" else 1024),
                             load_before=before, load_after=load())
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
        output.seek(0)
        return [output.read(b-a) for a, b in zip(offsets, offsets[1:])], stats


def benchmark(description, oracle, commands, parse_java, parse_blood, compare, describe):
    """Shared warm-cache, fresh-process benchmark for GDT report commands."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("sang", type=Path)
    parser.add_argument("--ghidra", type=Path, default=Path("/Applications/ghidra_12.0.3/Ghidra"))
    parser.add_argument("--pairs", type=int, default=4, help="even number of alternating pairs, minimum 4")
    parser.add_argument("--passes", type=int, default=1, choices=(1, 2, 4, 8),
                        help="repeat the archive set in the same JVM to amortize startup")
    parser.add_argument("--check", action="store_true", help="verify reports without any timing")
    parser.add_argument("--json", type=Path, help="save validated results and input identities")
    args = parser.parse_args()
    if args.pairs < 4 or args.pairs % 2:
        parser.error("choose an even number of pairs >= 4")
    if not args.check:
        load()
    ghidra = args.ghidra.resolve()
    sang = args.sang.resolve(strict=True)
    archives = sorted(ghidra.rglob("*.gdt"))
    if len(archives) != 16:
        parser.error(f"expected 16 GDTs, found {len(archives)}")
    jars = sorted((ghidra / "Framework").glob("*/lib/*.jar"))
    if not jars:
        parser.error("no Ghidra framework JARs")
    source = HARNESS / "ghidra" / f"{oracle}.java"
    props = dict(line.split("=", 1) for line in (ghidra / "application.properties").read_text().splitlines()
                 if "=" in line)
    files = {str(p.relative_to(ghidra)): identity(p) for p in archives}
    batch = archives * args.passes
    pairs = 0 if args.check else args.pairs
    results = dict(task=description, pairs=pairs, passes=args.passes, archives=files, input_bytes=sum(x["bytes"] for x in files.values()),
                   ghidra_version=props["application.version"], ghidra_revision=props.get("application.revision.ghidra"),
                   oracle=oracle, oracle_source=identity(source), executable=identity(sang),
                   system=platform.system(), machine=platform.machine(), samples=[])
    with slot("ghidra"), tempfile.TemporaryDirectory(prefix="exsanguinate-gdt-") as tmp:
        cp = os.pathsep.join(map(str, [tmp, *jars]))
        results["java"] = subprocess.check_output(["java", "-version"], stderr=subprocess.STDOUT,
                                                  text=True, timeout=30).splitlines()[0]
        subprocess.run(["javac", "-proc:none", "-classpath", cp, "-d", tmp, source], check=True, timeout=60)
        java = ["java", "-Djava.awt.headless=true", f"-Djava.io.tmpdir={tmp}", "-cp", cp, oracle, *batch]
        calls = {"Ghidra": [java], "Blood": commands(sang, archives) * args.passes}
        results["processes_per_batch"] = {name: len(batch) for name, batch in calls.items()}
        print(f"{args.passes} pass(es) over {len(archives)} GDTs, {results['input_bytes']:,} compressed bytes. "
              f"Per batch: 1 Ghidra JVM, {len(calls['Blood'])} sequential Blood processes.")

        def collect(name, expected=None, timed=False):
            outputs, stats = run_batch(calls[name], timed)
            rows = parse_java(outputs[0]) if name == "Ghidra" else parse_blood(outputs)
            if len(rows) != len(batch):
                raise SystemExit(f"{name}: {len(rows)} answers for {len(batch)} inputs")
            reference = rows[:len(archives)] if expected is None else expected
            for path, actual, target in zip(batch, rows, reference * args.passes, strict=True):
                compare(path, actual, target)
            return reference, stats

        reference, _ = collect("Ghidra")
        collect("Blood", reference)
        results["matched"] = describe(reference)
        print("Matched per pass", json.dumps(results["matched"], sort_keys=True))
        for i in range(pairs):
            order = ["Ghidra", "Blood"] if i % 2 == 0 else ["Blood", "Ghidra"]
            sample = dict(order=order)
            for name in order:
                _, sample[name] = collect(name, reference, timed=True)
            results["samples"].append(sample)
        if pairs:
            collect("Blood", reference)
            collect("Ghidra", reference)

    if identity(sang) != results["executable"] or files != {str(p.relative_to(ghidra)): identity(p) for p in archives}:
        raise SystemExit("Executable or input archives changed during the run")
    if pairs:
        results["method"] = ("Wall time includes process startups, file I/O and JSON emission. "
                             "Excludes Java compilation, validation and parsing by the harness. "
                             "Peak RSS is the largest single child in a batch. "
                             "Both sides matched before, during and after sampling.")
        print(results["method"])
        for name in calls:
            samples = [s[name] for s in results["samples"]]
            wall = statistics.median(s["wall_ms"] for s in samples)
            peak = statistics.median(s["peak_rss_bytes"] for s in samples)
            results[name] = dict(median_wall_ms=wall, median_per_pass_ms=wall / args.passes,
                                 median_peak_rss_bytes=peak)
            print(f"{name}: median batch {wall:.3f} ms, per pass {wall / args.passes:.3f} ms, median peak RSS {peak:,.0f} bytes")
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n")


REPORTS = ("db", "tables")


def commands(sang, archives):
    return [[sang, "packed", report, path] for path in archives for report in REPORTS]


def parse_java(stdout):
    return [json.loads(line[8:]) for line in stdout.splitlines() if line.startswith(b"SANG_DB ")]


def parse_blood(outputs):
    return [{"db": json.loads(db), "tables": json.loads(tables)}
            for db, tables in zip(outputs[::2], outputs[1::2], strict=True)]


def compare(path, actual, expected):
    for report in REPORTS:
        try:
            compare_report(report, actual[report], expected[report])
        except ValueError as error:
            raise SystemExit(f"{path.name} {report}: {error}") from error


def describe(rows):
    counts = [table_counts(row["tables"]) for row in rows]
    return dict(reports=len(rows) * len(REPORTS), tables=sum(map(len, counts)),
                records=sum(sum(c.values()) for c in counts))


if __name__ == "__main__":
    benchmark(__doc__, "SangDb", commands, parse_java, parse_blood, compare, describe)
