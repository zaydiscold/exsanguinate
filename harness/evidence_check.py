#!/usr/bin/env python3
"""Recalculate invariants in the recorded release measurements offline."""

import json
from functools import partial
from math import isclose, isfinite
from pathlib import Path
from statistics import median
import sys


RUN = Path(__file__).resolve().parents[1] / "docs/run"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_count(reported, calculated, label):
    require(reported == calculated, f"{label}: reported {reported}, calculated {calculated}")


def check_median(samples, reported, label, divisor=1):
    require(samples and all(isfinite(value) and value > 0 for value in samples),
            f"{label}: expected positive finite samples")
    calculated = median(samples) / divisor
    require(isclose(reported, calculated, rel_tol=1e-12, abs_tol=0),
            f"{label}: reported {reported}, calculated {calculated}")


def check_pairs(samples, count, sides):
    check_count(len(samples), count, "sample pair count")
    order = list(sides)
    for pair in samples:
        require(pair["order"] == order, "sample pairs must alternate run order")
        order = order[::-1]


def check_decode(report):
    require(report["results"], "expected at least one decoder workload")
    for row in report["results"]:
        for implementation in ("Blood", "C++"):
            for metric, samples_key in (("load_ms", "load_samples_ms"),
                                        ("decode_ms", "decode_samples_ms"),
                                        ("peak_rss_bytes", "peak_rss_samples_bytes")):
                samples = row[implementation][samples_key]
                label = f"{row['language']} {implementation} {metric}"
                check_count(len(samples), report["pairs"], f"{label} sample count")
                check_median(samples, row[implementation][metric], label)
    return report["executables"]["Blood"]["sha256"]


def check_archive(report, *, kind, passes):
    check_count(report["passes"], passes, "passes per batch")
    archives = report["archives"]
    check_count(report["input_bytes"], sum(row["bytes"] for row in archives.values()),
                "archive input bytes")
    matched = report["matched"]
    processes = len(archives)
    if kind == "db":
        processes *= 2
        check_count(matched["reports"], processes, "database report count")
    else:
        counts = matched["records_per_archive"]
        check_count(len(counts), len(archives), "archive record-count entries")
        check_count(matched["records"], sum(counts), "per-archive type total")
        check_count(matched["records"], matched["structs"] + matched["unions"], "struct and union total")
    check_count(report["processes_per_batch"]["Blood"], processes * report["passes"],
                "Blood processes per batch")
    samples = report["samples"]
    sides = ("Ghidra", "Blood")
    check_pairs(samples, report["pairs"], sides)
    for side in sides:
        wall = [pair[side]["wall_ms"] for pair in samples]
        rss = [pair[side]["peak_rss_bytes"] for pair in samples]
        summary = report[side]
        check_median(wall, summary["median_wall_ms"], f"{side} batch time")
        check_median(wall, summary["median_per_pass_ms"], f"{side} time per pass", report["passes"])
        check_median(rss, summary["median_peak_rss_bytes"], f"{side} peak RSS")
    return report["executable"]["sha256"]


def check_workflows(report):
    require(report["workflows"], "expected at least one project workflow")
    sides = ("baseline", "candidate")
    for command, row in report["workflows"].items():
        samples = row["pairs"]
        check_pairs(samples, report["pairs_per_workflow"], sides)
        for side in sides:
            label = f"{command} {side}"
            check_median([pair[side]["wall_ns"] for pair in samples], row[side]["median_ms"],
                         f"{label} time", 1_000_000)
            check_median([pair[side]["peak_rss_bytes"] for pair in samples],
                         row[side]["median_peak_rss_bytes"], f"{label} peak RSS")
        ratios = [pair["baseline"]["wall_ns"] / pair["candidate"]["wall_ns"] for pair in samples]
        check_median(ratios, row["median_paired_speedup"], f"{command} paired speedup")
    return report["binaries"]["candidate"]["sha256"]


def check_roundtrip(report):
    require(report["libraries"], "expected at least one roundtrip library")
    totals = report["totals"]
    for metric in ("functions", "agree", "differ", "untested", "matching_calls"):
        check_count(totals[metric], sum(row[metric] for row in report["libraries"]), metric)
    check_count(totals["functions"], totals["agree"] + totals["differ"] + totals["untested"],
                "roundtrip function outcomes")
    check_count(totals["attempts"], totals["functions"] * report["trials"], "roundtrip attempts")
    require(0 <= totals["matching_calls"] <= totals["attempts"], "roundtrip matches exceed attempts")
    return report["executable_sha256"]


def check_listings(report):
    timed = json.loads((RUN / "release-decode.json").read_text(encoding="utf-8"))
    require(report["executables"] == timed["executables"], "listing executable identities differ")
    rows = {row["language"]: row for row in report["results"]}
    require(len(rows) == len(report["results"]) == 12, "expected twelve distinct listing targets")
    for row in rows.values():
        require(row["lines"] > 0, "empty listing")
        for key in ("input_sha256", "listing_sha256"):
            require(len(row[key]) == 64 and len(bytes.fromhex(row[key])) == 32, f"invalid {key}")
    for run in timed["results"]:
        row = rows[run["language"]]
        for key in ("input_sha256", "listing_sha256", "lines"):
            require(row[key] == run[key], f"listing identity differs for {run['language']} {key}")
    return report["executables"]["Blood"]["sha256"]


def check_core():
    def read(name):
        return json.loads((RUN / name).read_text(encoding="utf-8"))

    data = read("../results.json")
    digest = data["binary_sha256"]
    gates = {row["label"]: row for row in data["gates"]}
    require(len(gates) == len(data["gates"]), "duplicate scorecard entry")

    def gate(label, passed, total):
        row = gates[label]
        check_count((row["passed"], row["total"]), (passed, total), label)

    def identity(report_hash):
        require(report_hash == digest, "core results refer to a different executable")

    matrix = read("roundtrip-core.json")
    identity(check_roundtrip(matrix))
    gate("Function configurations with agreeing results",
         matrix["totals"]["agree"], matrix["totals"]["functions"])

    delta = read("native-changes.json")
    identity(delta["candidate_sha256"])
    prior = read("roundtrip-reviewed.json")
    require(delta["baseline_sha256"] == prior["executable_sha256"], "C baseline identity changed")
    workflows = read("release-workflows.json")
    check_count(data["workflow_sha256"], check_workflows(workflows), "workflow build identity")
    require(len(data["workflows"]) == len(workflows["workflows"]), "missing workflow timing")
    for measured in data["workflows"]:
        name = measured["task"]
        row = workflows["workflows"]["graph" if name == "export-graph" else name]
        check_count(measured["before_ms"], row["baseline"]["median_ms"], "workflow baseline")
        check_count(measured["after_ms"], row["candidate"]["median_ms"], "workflow candidate")
    require(delta["matcher"] == "candidate", "expected one matcher for both C listings")
    seen = set()
    gained = lost = 0
    for item in delta["changes"]:
        key = (item["file"], item["check"])
        require(key not in seen and key[1] > 0, f"invalid C check ID {key}")
        seen.add(key)
        require(item["before"] != item["after"], f"unchanged verdict for {key}")
        gained += item["after"] == "pass"
        lost += item["before"] == "pass"
    check_count((delta["gained"], delta["lost"]), (gained, lost), "changed verdict counts")
    check_count(delta["before"]["passed"], delta["retained"] + lost, "old C text matches")
    after = delta["after"]
    check_count(after["passed"], delta["retained"] + gained, "new C text matches")
    check_count(after["emitted"] + after["refused"], after["eligible"], "program counts")
    total = sum(after[k] for k in ("passed", "unsupported", "mismatched", "skipped_checks"))
    gate("Native C text expectations", after["passed"], total)
    gate("Eligible programs emitting native C", after["emitted"], after["eligible"])
    log = (RUN / "verification-core.txt").read_text(encoding="utf-8")
    require(any(json.loads(line.split(": ", 1)[1]) == after
                for line in log.splitlines() if line.startswith("Native C text with ")),
            "C corpus changed between runs")
    require(f'{gates["Regression suites"]["passed"]} regression checks passed. Java comparisons included.' in log,
            "integrated run missing or count changed")
    native = (RUN / "native-core.txt").read_text(encoding="utf-8")
    count = gates["Native tests"]["passed"]
    require(f"executed={count} passed={count} failed=0 skipped=0 refused=0" in native,
            "Blood test count changed")

    listing = read("listings-core.json")
    identity(listing["executables"]["Blood"]["sha256"])
    check_count(listing["executables"]["Blood"]["bytes"], data["binary_bytes"], "executable size")
    require(listing["results"] == read("listings-12.json")["results"],
            "listing rows changed relative to the twelve reference targets")
    recorded = "timing_sha256" in data
    timing_digest = data.get("timing_sha256", digest)
    if recorded:
        require(timing_digest == delta["baseline_sha256"], "unrecognized timing baseline")
    decode = read("release-decode.json" if recorded else "extended-core.json")
    require(check_decode(decode) == timing_digest, "decoder executable changed")
    require(decode["executables"]["C++"] == listing["executables"]["C++"], "C++ reference changed")
    listings = {row["language"]: row for row in listing["results"]}
    check_count(len(listings), 12, "listing targets")
    require(len(decode["results"]) == len(data["benchmarks"]) == (2 if recorded else 12),
            "missing target comparison")
    for row, timing in zip(decode["results"], data["benchmarks"]):
        reference = listings.pop(row["language"])
        for key in ("input_sha256", "listing_sha256", "lines"):
            check_count(row[key], reference[key], f"{row['language']} {key}")
        for label, key in (("Blood", "blood"), ("C++", "cpp")):
            check_count(timing[key + "_ms"], row[label]["decode_ms"], row["language"])
            check_count(timing[key + "_rss"], row[label]["peak_rss_bytes"], row["language"])
    prefix = "release" if recorded else "core"
    archives = data["archive_benchmarks"]
    require(len(archives) == 4, "expected four archive tasks")
    for row, (passes, kind) in zip(archives, [(1, "db"), (1, "types"), (4, "db"), (4, "types")]):
        report = read(f"{prefix}-{kind}-{passes}.json")
        check_count(check_archive(report, kind=kind, passes=passes), timing_digest, kind)
        check_count(row["passes"], passes, "archive pass count")
        for label, key in (("Blood", "blood"), ("Ghidra", "java")):
            check_count(row[key + "_ms"], report[label]["median_per_pass_ms"], kind)
            check_count(row[key + "_rss"], report[label]["median_peak_rss_bytes"], kind)


def main():
    checks = {"listings-12.json": check_listings, "release-decode.json": check_decode, "release-workflows.json": check_workflows,
              "roundtrip-reviewed.json": check_roundtrip}
    for kind in ("db", "types"):
        for passes in (1, 4):
            checks[f"release-{kind}-{passes}.json"] = (
                partial(check_archive, kind=kind, passes=passes))
    digests = {}
    for filename, check in checks.items():
        try:
            report = json.loads((RUN / filename).read_text(encoding="utf-8"))
            digests[filename] = check(report)
        except (OSError, KeyError, TypeError, ValueError, ZeroDivisionError) as error:
            print(f"docs/run/{filename}: {error}", file=sys.stderr)
            return 1
    expected = digests["release-decode.json"]
    for filename, digest in digests.items():
        if digest != expected:
            print(f"docs/run/{filename}: executable digest differs from release-decode.json",
                  file=sys.stderr)
            return 1
    try:
        check_core()
    except (OSError, KeyError, TypeError, ValueError, ZeroDivisionError) as error:
        print(f"Core measurements: {error}", file=sys.stderr)
        return 1
    print(f"Verified both checkpoints, {len(checks)} prior reports, C verdicts, timings and build identities.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
