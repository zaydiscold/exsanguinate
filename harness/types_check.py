"""Compare packed types with Ghidra primary records, in key order, including duplicate names."""
import argparse
from collections import Counter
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
    source = Path(__file__).resolve().parent / "ghidra" / "SangTypes.java"
    subprocess.run(["javac", "-proc:none", "-classpath", cp, "-d", work, source],
                   timeout=60, check=True)
    command = ["java", "-Djava.awt.headless=true", f"-Djava.io.tmpdir={work}",
               "-cp", cp, "SangTypes", *archives]
    output = subprocess.check_output(command, timeout=120, encoding="utf-8")
    results = [json.loads(line[11:]) for line in output.split("\n") if line.startswith("SANG_TYPES ")]
    if len(results) != len(archives):
        raise SystemExit(f"Ghidra reported {len(results)} of {len(archives)} archives")
    return results


def compare(actual, expected):
    if not isinstance(actual, list):
        raise ValueError(f"expected an array, got {type(actual).__name__}")
    if len(actual) != len(expected):
        raise ValueError(f"expected {len(expected)} rows, got {len(actual)}")
    for i, (row, ref) in enumerate(zip(actual, expected)):
        if row != ref or type(row["size"]) is not int or type(row["components"]) is not int:
            raise ValueError(f"row {i}: expected {ref!r}, got {row!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang")
    parser.add_argument("--ghidra", type=Path, default=Path("/Applications/ghidra_12.0.3/Ghidra"))
    args = parser.parse_args()
    archives = sorted(args.ghidra.rglob("*.gdt"))
    if not archives:
        raise SystemExit("no .gdt archives found")
    with tempfile.TemporaryDirectory(prefix="sang-types-") as directory:
        results = reference(args.ghidra, archives, Path(directory))
    schemas = Counter(r["schema"] for r in results)
    kinds = Counter(row["kind"] for result in results for row in result["rows"])
    print(f"Ghidra read {len(archives)} archives, schemas {dict(schemas)}, "
          f"{kinds['struct']} structs, {kinds['union']} unions")
    failures = 0
    for path, result in zip(archives, results):
        p = subprocess.run([args.sang, "packed", "types", path], capture_output=True, timeout=30)
        try:
            if p.returncode:
                raise ValueError(f"exit {p.returncode} {p.stderr[:180]!r}")
            compare(json.loads(p.stdout), result["rows"])
        except ValueError as error:
            failures += 1
            if failures <= 6:
                print(f"{path.name}: {str(error)[:400]}")
    print(f"{len(archives) - failures}/{len(archives)} packed types arrays matched")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
