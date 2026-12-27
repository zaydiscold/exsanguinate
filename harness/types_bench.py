"""Compare Ghidra and Exsanguinate composite type summaries on the 16 installed GDT archives.

One SangTypes JVM reads the complete set in order. Blood runs one sequential
`packed types` process per archive. Both start from the packed archive, read the
primary Composite Data Types records, and emit JSON. The Java reference also
writes temporary DB files and emits schema metadata. Only the four shared row
fields are compared. Compilation, Python parsing and validation are untimed.
"""

from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from db_bench import benchmark  # noqa: E402
from types_check import compare as compare_rows  # noqa: E402


ARCHIVES = 16
RECORDS = 16_806
FIELDS = ("name", "kind", "size", "components")
FIELD_NAMES = frozenset(FIELDS)
PREFIX = b"SANG_TYPES "


def commands(sang, archives):
    if len(archives) != ARCHIVES:
        raise ValueError(f"expected {ARCHIVES} GDT archives, found {len(archives)}")
    return [[sang, "packed", "types", archive] for archive in archives]


def checked(groups):
    if not groups or len(groups) % ARCHIVES or any(not isinstance(rows, list) for rows in groups):
        raise ValueError(f"expected {ARCHIVES} arrays, one per GDT archive")
    for start in range(0, len(groups), ARCHIVES):
        total = sum(len(rows) for rows in groups[start:start + ARCHIVES])
        if total != RECORDS:
            raise ValueError(f"expected {RECORDS} primary type records, received {total}")
    return groups


def parse_java(stdout):
    return checked([json.loads(line[len(PREFIX):])["rows"]
                    for line in stdout.split(b"\n") if line.startswith(PREFIX)])


def parse_blood(outputs):
    return checked([json.loads(output) for output in outputs])


def compare(archive, actual, expected):
    # Do not index by name. Distinct records can have the same spelling.
    for i, row in enumerate(expected):
        if (not isinstance(row, dict) or row.keys() != FIELD_NAMES or
                not isinstance(row["name"], str) or row["kind"] not in ("struct", "union") or
                type(row["size"]) is not int or type(row["components"]) is not int):
            raise ValueError(f"{archive.name}: invalid reference row {i}: {row!r}")
    try:
        compare_rows(actual, expected)
    except ValueError as error:
        raise ValueError(f"{archive.name}: {error}") from error


def describe(rows):
    kinds = Counter(row["kind"] for group in rows for row in group)
    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "fields": list(FIELDS),
        "records": sum(kinds.values()),
        "structs": kinds["struct"],
        "unions": kinds["union"],
        "records_per_archive": [len(group) for group in rows],
        "ordered_rows_sha256": hashlib.sha256(canonical.encode()).hexdigest(),
    }


if __name__ == "__main__":
    benchmark(__doc__, "SangTypes", commands, parse_java, parse_blood, compare, describe)
