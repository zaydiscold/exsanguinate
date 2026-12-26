"""Compare sang packed db/tables against the installed Ghidra framework.
Run python3 harness/db_check.py /path/to/sang [additional.gzf ...].
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def reference(ghidra, archives, work):
    jars = sorted((ghidra / "Framework").glob("*/lib/*.jar"))
    if not jars:
        raise SystemExit(f"No framework JARs in {ghidra}")
    cp = os.pathsep.join(map(str, [work, *jars]))
    source = Path(__file__).resolve().parent / "ghidra" / "SangDb.java"
    subprocess.run(["javac", "-proc:none", "-classpath", cp, "-d", work, source],
                   timeout=60, check=True)
    command = ["java", "-Djava.awt.headless=true", f"-Djava.io.tmpdir={work}",
               "-cp", cp, "SangDb", *archives]
    data = subprocess.check_output(command, timeout=120, text=True)
    rows = [json.loads(line[8:]) for line in data.splitlines() if line.startswith("SANG_DB ")]
    if len(rows) != len(archives):
        raise SystemExit(f"Ghidra reported {len(rows)} of {len(archives)} archives")
    return rows


def table_counts(rows):
    if not isinstance(rows, list):
        raise ValueError("expected a table array")
    result = {}
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"name", "records"}
                or type(row["records"]) is not int or not isinstance(row["name"], str)
                or row["name"] in result):
            raise ValueError(f"invalid or duplicate table {row!r}")
        result[row["name"]] = row["records"]
    return result


def compare(command, actual, expected):
    if command == "tables":
        actual, expected = table_counts(actual), table_counts(expected)
    if not isinstance(actual, dict):
        raise ValueError(f"expected object, got {type(actual).__name__}")
    for key in sorted(set(expected) | set(actual)):
        if key not in expected or key not in actual or json.dumps(
                actual[key], sort_keys=True) != json.dumps(expected[key], sort_keys=True):
            raise ValueError(f"{key}: expected {expected.get(key)!r}, got {actual.get(key)!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang")
    parser.add_argument("extra", nargs="*", type=Path)
    parser.add_argument("--ghidra", type=Path, default=Path("/Applications/ghidra_12.0.3/Ghidra"))
    parser.add_argument("--only", choices=("db", "tables"))
    args = parser.parse_args()
    archives = sorted(args.ghidra.rglob("*.gdt")) + args.extra
    if not archives:
        raise SystemExit("no archives found")
    with tempfile.TemporaryDirectory(prefix="sang-db-") as directory:
        expected = reference(args.ghidra, archives, Path(directory))
    counts = [table_counts(row["tables"]) for row in expected]
    print(f"Ghidra read {len(archives)} files, {sum(map(len, counts))} main tables, "
          f"{sum(sum(c.values()) for c in counts)} records")
    failures = 0
    commands = [args.only] if args.only else ["db", "tables"]
    for archive, row in zip(archives, expected):
        for command in commands:
            run = subprocess.run([args.sang, "packed", command, archive],
                                 capture_output=True, timeout=30)
            try:
                if run.returncode:
                    raise ValueError(f"exit {run.returncode} {run.stderr[:160]!r}")
                compare(command, json.loads(run.stdout), row[command])
            except ValueError as error:
                failures += 1
                if failures <= 6:
                    print(f"{archive.name} {command}: {error}")
    checks = len(archives) * len(commands)
    print(f"{checks - failures}/{checks} reports matched for {', '.join(commands)}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
