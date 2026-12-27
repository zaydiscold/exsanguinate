"""Local saved workbench fixtures only. No program binaries or Ghidra required."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def function(at, name, body="", **extra):
    return dict(address=hex(at), end=hex(at + 4), name=name, bytes=body,
                blocks=[], references=[], **{"import": False}, **extra)


def project(*rows, **extra):
    return dict(bloodwork_project=1, processor="x86-64", strings=[], functions=list(rows), **extra)


def note(at, text):
    return dict(address=hex(at), type="end-of-line", text=text)


def mark(at):
    return dict(address=hex(at), type="Note", category="Exsanguinate", description="")


def check(sang, directory):
    left, right, saved = [directory / name for name in ("base.json", "target.json", "out.json")]

    def transfer(a, b, reject=False):
        left.write_text(json.dumps(a))
        right.write_text(json.dumps(b))
        run = subprocess.run([sang, "transfer", left, right], capture_output=True)
        if reject:
            assert run.returncode == 1 and not run.stdout, run
            return
        assert run.returncode == 0, run.stderr
        saved.write_bytes(run.stdout)
        subprocess.run([sang, "workbench", saved], stdout=subprocess.DEVNULL, check=True)
        return json.loads(run.stdout)

    base = project(function(16, "decode", "AA112233"),
                   function(32, "custom", original_name="sub_20", named_by_file=False,
                            complete=True, c="int sub_20(void) { return 7; }"),
                   comments=[note(17, 'line "one"\nπ'), note(32, "entry"), note(33, "unsafe")],
                   bookmarks=[mark(18)])
    target = project(function(256, "sub_100", "aa112233"),
                     function(512, "FUN_200", complete=True, c="int FUN_200(void){return 7;}"),
                     extension={"opaque": [True, None, "π"]})
    result = transfer(base, target)
    expected = json.loads(json.dumps(target))
    for row, name in zip(expected["functions"], ["decode", "custom"]):
        row.update(original_name=row["name"], name=name)
    expected.update(comments=[note(257, 'line "one"\nπ'), note(512, "entry")], bookmarks=[mark(258)])
    legacy = dict(base, bookmarks=[dict(mark(18), category="Sanguinate")])
    assert transfer(legacy, target) == expected
    assert result == expected, result
    assert transfer(base, result) == result
    named = project(function(256, "sub_cafe", "aa112233", named_by_file=True))
    plain = project(function(16, "decode", "aa112233"))
    assert transfer(plain, named) == named
    generated = project(function(256, "sub_100", "aa112233", named_by_file=False))
    renamed = transfer(plain, generated)
    assert renamed["functions"][0]["name"] == "decode"
    left.write_text(json.dumps(generated))
    right.write_text(json.dumps(renamed))
    assert json.loads(subprocess.check_output([sang, "compare", left, right]))["matched"][0]["renamed"]

    def split_project(addr, **extra):
        split = function(addr, "split", ranges=[
            dict(start=hex(addr), end=hex(addr + 8)),
            dict(start=hex(addr + 48), end=hex(addr + 54)),
        ])
        split["end"] = hex(addr + 54)
        return project(split, function(addr + 24, "middle"), **extra)

    annotated = split_project(0x100, comments=[note(0x118, "entry"), note(0x131, "tail")])
    destination = split_project(0x200)
    assert transfer(annotated, destination) == dict(destination, comments=[note(0x218, "entry")])
    changes = json.loads(subprocess.check_output([sang, "compare", left, right]))["matched"]
    assert {x["before"]["name"] for x in changes if x["annotations"] == "changed"} == {"split", "middle"}
    invalid = split_project(0x100)
    invalid["functions"][0]["ranges"][1]["end"] = "0x130"
    transfer(invalid, destination, True)
    edited = project(function(256, "FUN_100", "aa112233", original_name="old"),
                     comments=[note(257, "mine")], bookmarks=[mark(258)])
    assert transfer(base, edited) == edited
    for b in [project(function(64, "sub_40", "aa112233"), function(80, "sub_50", "aa112233")),
              project(function(64, "decode", "0011"), function(80, "sub_50", "aa112233"))]:
        assert transfer(base, b) == b
    overlap = project(function(64, "kept", "aa112233"), function(65, "other"))
    assert transfer(base, overlap) == overlap
    dup = project(function(16, "decode", "aa112233"), comments=[note(17, "a"), note(17, "b")])
    kept = project(function(64, "kept", "aa112233"))
    assert transfer(dup, kept) == kept
    changed = project(function(80, "decode", "ff"))
    assert transfer(base, changed) == changed
    entry = project(function(16, "start"), comments=[note(16, "entry")])
    moved = project(function(80, "start"))
    for snapshot in (entry, moved):
        del snapshot["functions"][0]["end"]
    assert transfer(entry, moved) == dict(moved, comments=[note(80, "entry")])
    crossing = project(function(79, "other"), function(80, "start"))
    assert transfer(entry, crossing) == crossing
    transfer(base, dict(target, processor="arm64"), True)
    transfer(base, project(function(1, "dup"), function(1, "dup")), True)
    transfer(base, dict(target, strings=None), True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]).resolve(), Path(tmp))
    print("Transfer workflow passed")
