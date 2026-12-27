"""Carry a synthetic saved project through C import, CSV review, history and batch reopen."""

import argparse
import base64
import csv
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile


HEADER = b"""#pragma pack(push, wire, 1)
typedef struct { unsigned char kind; unsigned int reading; } Sample;
#pragma pack(pop, wire)
int decode(const Sample *sample);
void reset(void);
"""
ORIGINAL = 'Check reading, "raw"'
REVIEWED = 'Verified reading, "calibrated"\nUnits in \u00b0C'
COLUMNS = ["id", "kind", "address", "type", "category", "text", "revision"]


def example():
    def function(name, start, code):
        return {"name": name, "address": hex(start), "end": hex(start + 16),
                "import": False, "named_by_file": True, "complete": True,
                "blocks": [], "references": [], "c": code}

    return {
        "bloodwork_project": 1, "name": "weather", "format": "ELF64",
        "processor": "x86", "language": "x86:LE:64:default:gcc", "endian": "little",
        "functions": [function("decode", 0x1000, "int decode(const Sample *s) { return s->reading; }"),
                      function("reset", 0x1010, "void reset(void) { }")],
        "strings": [], "labels": [{"address": "0x1004", "name": "sample_value", "exsanguinate_label": True}],
        "comments": [{"address": "0x1004", "type": "end-of-line", "text": ORIGINAL}],
        "bookmarks": [{"address": "0x1010", "type": "Note", "category": "Review", "description": "Keep reset"}],
        "capture": {"sequence": 2 ** 63 + 27, "location": "Montréal"},
    }


def embedded(page, key):
    match = re.search(rb"<div hidden id='" + key + rb"'>([a-zA-Z0-9+/=]+)</div>", page)
    assert match, ("missing embedded data", key)
    return json.loads(base64.b64decode(match[1], validate=True))


def workflow(binary, root):
    def run(*args, reject=False):
        result = subprocess.run([binary, *args], capture_output=True, cwd=root, timeout=60)
        if reject:
            assert result.returncode > 0 and result.stderr and not result.stdout, (args, result.returncode)
        else:
            assert result.returncode == 0, (args, result.returncode, result.stderr[:500])
        return result.stdout

    def create(name, content):
        path = root / name
        with path.open("xb") as out:
            out.write(content)
        return path

    saved = example()
    original = json.dumps(saved, ensure_ascii=False).encode()
    base = create("weather.json", original)
    header = create("sample.h", HEADER)
    before = run("parse-c", header, "--project", base)
    first = create("typed.json", before)
    project = json.loads(before)
    assert all(project[key] == value for key, value in saved.items())
    assert project["c_layouts"] == [{"name": "Sample", "pack": 1, "size": 5, "alignment": 1}]
    types = {t["name"]: t for t in project["data_types"]}
    assert types["Sample"]["children"][1]["offset"] == "1"
    assert {name for name, t in types.items() if t["kind"] == "function_def"} == {"decode", "reset"}
    prototypes = {p["name"]: p for p in project["c_prototypes"]}
    assert prototypes["decode"]["parameters"][0]["type"] == "Sample *"
    assert prototypes["reset"]["parameters"] == [] and prototypes["reset"]["return_type"]["type"] == "void"

    store = root / "versions"
    notes = ("Imported sample header", "Verified temperature, °C")
    assert json.loads(run("history", "save", first, store, notes[0]))["version"] == 1
    exported = run("markup-table", "export", first)
    reader = csv.DictReader(io.StringIO(exported.decode("utf-8-sig"), newline=""), strict=True)
    assert reader.fieldnames == COLUMNS
    rows = list(reader)
    assert len(rows) == 2 and all(row["revision"] for row in rows)
    assert {r["kind"]: r["text"] for r in rows} == {
        "comment": ORIGINAL, "bookmark": saved["bookmarks"][0]["description"]}
    comment, = [row for row in rows if row["kind"] == "comment"]
    assert int(comment["address"], 16) == 0x1004
    comment["text"] = REVIEWED
    table = io.StringIO(newline="")
    writer = csv.DictWriter(table, fieldnames=COLUMNS)
    writer.writeheader()
    writer.writerows(reversed(rows))
    edits = create("review.csv", table.getvalue().encode())
    after = run("markup-table", "apply", first, edits)
    second = create("reviewed.json", after)
    expected = json.loads(before)
    expected["comments"][0]["text"] = REVIEWED
    assert json.loads(after) == expected, "CSV edit must change only the selected comment"
    assert json.loads(run("history", "save", second, store, notes[1]))["version"] == 2
    listing = json.loads(run("history", "list", store))
    assert listing["exsanguinate_history"] == 1
    assert [(v["version"], v["comment"], v["bytes"]) for v in listing["versions"]] == [
        (1, notes[0], len(before)), (2, notes[1], len(after))]

    restored = []
    for number, content in enumerate((before, after), 1):
        path = root / f"restored-{number}.json"
        run("history", "export", store, str(number), path)
        assert path.read_bytes() == content, ("history changed saved bytes", number)
        restored.append(path)
    # The first snapshot must still accept its original review. The edited
    # snapshot must refuse the same table, even though row IDs are unchanged.
    assert run("markup-table", "apply", restored[0], edits) == after
    run("markup-table", "apply", restored[1], edits, reject=True)
    xml = create("reviewed.xml", run("export-xml", restored[1]))
    imported = json.loads(run("import-xml", xml))
    assert imported["data_types"] == project["data_types"]
    assert imported["comments"] == expected["comments"]
    difference = json.loads(run("compare", *restored))
    assert not any(difference[key] for key in ("added", "removed", "uncertain")), difference
    assert len(difference["matched"]) == 2
    assert all(m["body"] == m["calls"] == "unchanged" for m in difference["matched"])
    changes = {m["before"]["name"]: (m["after"]["name"], m["status"], m["annotations"])
               for m in difference["matched"]}
    assert changes == {"decode": ("decode", "changed", "changed"),
                       "reset": ("reset", "unchanged", "unchanged")}, changes

    collection = root / "review"
    result = run("batch", "process", collection, *restored)
    index = json.loads(result)
    assert (collection / "index.json").read_bytes() == result
    assert embedded((collection / "index.html").read_bytes(), b"projects") == index
    assert index["mode"] == "process" and index["succeeded"] == 2 and index["failed"] == 0
    assert len(index["items"]) == 2
    for i, item in enumerate(index["items"], 1):
        assert item["ok"] and item["input"] == str(restored[i - 1])
        assert item["snapshot"] == f"{i}.json" and item["workbench"] == f"{i}.html"
        snapshot = collection / item["snapshot"]
        assert snapshot.read_bytes() == (before if i == 1 else after)
        page = (collection / item["workbench"]).read_bytes()
        assert embedded(page, b"payload") == (project if i == 1 else expected)
        assert page == run("workbench", snapshot)
    assert header.read_bytes() == HEADER and base.read_bytes() == original
    assert first.read_bytes() == before and second.read_bytes() == after
    assert edits.read_bytes() == table.getvalue().encode()
    print("Project workflow passed. Packed C types, two signatures and one reviewed comment survived "
          "two history exports and batch reopen. Compare isolated the edit and stale CSV was refused.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run this harness without Python optimization to enable assertions.")
    with tempfile.TemporaryDirectory(prefix="project-workflow-") as folder:
        workflow(args.binary.resolve(strict=True), Path(folder))


if __name__ == "__main__":
    main()
