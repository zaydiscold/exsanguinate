"""Local saved workbench fixtures only. No program binaries or Ghidra required."""
from copy import deepcopy
import hashlib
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


def review(before, after, decisions):
    return dict(exsanguinate_review=1, base_sha256=hashlib.sha256(before.read_bytes()).hexdigest(),
                target_sha256=hashlib.sha256(after.read_bytes()).hexdigest(), decisions=decisions)


def decision(pair, choice="accept"):
    return dict(before=pair["before"]["address"], after=pair["after"]["address"], decision=choice)


def reviewed(sang, before, after, doc, reject=False):
    path = before.parent / "review.json"
    payload = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
    path.write_bytes(payload)
    originals = before.read_bytes(), after.read_bytes()
    result = subprocess.run([sang, "transfer", before, after, "--review", path],
                            timeout=30, capture_output=True)
    assert (before.read_bytes(), after.read_bytes()) == originals and path.read_bytes() == payload
    if reject:
        assert result.returncode > 0 and result.stderr and not result.stdout, (result, payload[:400])
    else:
        assert result.returncode == 0 and result.stdout, result.stderr
    return result.stdout


def check_review(sang, directory):
    left, right = directory / "before.json", directory / "after.json"
    base = project(function(0xA, "read_sample", "Aa112233"),
                   function(0x20, "write_sample", "bb112233"),
                   function(0x40, "steady"),
                   function(0x60, "missing"),
                   comments=[note(0xA, "accepted"), note(0xC, "inside"), note(0x21, "rejected"),
                             note(0x40, "omitted"), note(0x60, "no match")],
                   bookmarks=[mark(0xB), mark(0x20), mark(0x40)])
    target = project(function(0x120, "FUN_120", "BB112233"),
                     function(0x10A, "sub_10a", "aa112233"),
                     function(0x140, "steady"),
                     function(0x160, "added"),
                     labels=[dict(address="0x10b", name="slot")],
                     comments=[note(0x160, "existing")],
                     extension={"large": 2 ** 63 + 19, "notes": [False, None, "π"]})
    left.write_text(json.dumps(base, ensure_ascii=False) + "\n")
    right.write_text(json.dumps(target, indent=2) + "\r\n")
    report = json.loads(subprocess.check_output([sang, "compare", left, right], timeout=30))
    matches = {pair["before"]["name"]: pair for pair in report["matched"]}
    assert set(matches) == {"read_sample", "write_sample", "steady"}
    accept = decision(matches["read_sample"])
    reject = decision(matches["write_sample"], "reject")
    other = decision(matches["steady"])
    doc = review(left, right, [reject, accept])
    expected = deepcopy(target)
    expected["functions"][1].update(name="read_sample", original_name="sub_10a")
    expected["comments"] += [note(0x10A, "accepted"), note(0x10C, "inside")]
    expected["bookmarks"] = [mark(0x10B)]
    raw = reviewed(sang, left, right, doc)
    assert json.loads(raw) == expected
    assert reviewed(sang, left, right, dict(doc, decisions=[accept])) == raw
    output = directory / "preview.json"
    output.write_bytes(raw)
    subprocess.run([sang, "workbench", output], stdout=subprocess.DEVNULL, check=True, timeout=30)
    for choices in ([], [reject]):
        assert reviewed(sang, left, right, dict(doc, decisions=choices)) == right.read_bytes()
    # Exact data must match even if the semantic difference is only whitespace.
    for path in (left, right):
        saved = path.read_bytes()
        path.write_bytes(saved + b" ")
        reviewed(sang, left, right, doc, reject=True)
        path.write_bytes(saved)
    reviewed(sang, left, output, doc, reject=True)
    reviewed(sang, right, left, doc, reject=True)
    for key in doc:
        reviewed(sang, left, right, {k: v for k, v in doc.items() if k != key}, reject=True)
    encoded = json.dumps(doc).encode()
    for invalid in (
        b"", b"{}", b"[]", b"\xef\xbb\xbf" + encoded, encoded + b"{}",
        b'{"exsanguinate_review":1,' + encoded[1:],
        b'{"decisi\\u006fns":[],' + encoded[1:],
        encoded.replace(b'"before":', b'"b\\u0065fore":"0x0","before":', 1),
        encoded.replace(b'"decision":', b'"decision":"accept","decision":', 1),
        dict(doc, extra=False), dict(doc, exsanguinate_review=1.0), dict(doc, exsanguinate_review=True),
        dict(doc, exsanguinate_review="1"), dict(doc, exsanguinate_review=2),
        dict(doc, base_sha256=doc["base_sha256"].upper()), dict(doc, target_sha256=""),
        dict(doc, decisions=None), dict(doc, decisions={}),
    ):
        reviewed(sang, left, right, invalid, reject=True)
    for row in (
        None, {}, {"before": "0xa", "after": "0x10a"}, dict(accept, extra="x"),
        dict(accept, before="0x0a"), dict(accept, before="0xA"), dict(accept, before=10),
        dict(accept, after="0X10a"), dict(accept, after="0x010a"), dict(accept, after="0x10b"),
        dict(accept, decision=True), dict(accept, decision="Accept"), dict(accept, decision=""),
        dict(accept, decision="pending"), dict(accept, before="0x60", after="0x160"),
        dict(accept, after="0x120"), dict(reject, after="0x10a"), dict(accept, before="0x10000000000000000")
    ):
        reviewed(sang, left, right, dict(doc, decisions=[other, row]), reject=True)
    for decisions in ([accept, accept], [reject, reject], [accept, dict(accept, decision="reject")],
                      [accept, dict(reject, before=accept["before"])], [accept, dict(reject, after=accept["after"])]):
        reviewed(sang, left, right, dict(doc, decisions=decisions), reject=True)
    for extra in (["--review"], ["--decisions", "review.json"], ["--review", directory / "missing.json"],
                  ["--review", "a", "b"]):
        result = subprocess.run([sang, "transfer", left, right, *extra], capture_output=True, timeout=30)
        assert result.returncode > 0 and result.stderr and not result.stdout
    reviewed(sang, left, right, encoded.ljust(16 * 1024 * 1024 + 1, b" "), reject=True)

    # Neither equal bodies with multiple possible peers nor conflicting symbol
    # and body evidence can be turned into a match by a decision.
    for alternative in (
        project(function(0x10A, "sub_10a", "aa112233"), function(0x120, "sub_120", "aa112233")),
        project(function(0x10A, "sub_10a", "aa112233"), function(0x120, "read_sample", "02")),
        project(function(0x10A, "sub_10a", "aa112233"), function(0x10A, "duplicate")),
        dict(target, processor="arm64"),
    ):
        right.write_text(json.dumps(alternative))
        reviewed(sang, left, right, review(left, right, [accept]), reject=True)
    original = json.dumps(target)
    for malformed in (
        '{"functions":[],' + original[1:],
        original.replace('"address":', '"address":"0x44","address":', 1),
        original.replace('"text":', '"text":"duplicate","text":', 1),
    ):
        right.write_text(malformed)
        reviewed(sang, left, right, review(left, right, [accept]), reject=True)


def check_identity(sang, directory):
    left = directory / "entry.json"
    right = directory / "moved.json"
    # A unique pair can have an uncertain body status. Entries remain usable
    # even when no bounds exist and the address is above JS's exact range.
    destination = 0xFFFFFFFFFFFFFFFF
    source = function(0, "entry")
    target = function(destination, "entry")
    for row in (source, target):
        del row["end"]
    left.write_text(json.dumps(project(source, comments=[note(0, "entry only")])))
    right.write_text(json.dumps(project(target)))
    report = json.loads(subprocess.check_output([sang, "compare", left, right], timeout=30))
    pair, = report["matched"]
    assert pair["status"] == "uncertain"
    explicit = decision(pair)
    assert explicit["before"] == "0x0" and explicit["after"] == hex(destination)
    raw = reviewed(sang, left, right, review(left, right, [explicit]))
    assert json.loads(raw) == project(target, comments=[note(destination, "entry only")])
    # A target collision still wins. When all eligible changes are blocked,
    # preserve the exact target bytes so subsequent CSV reviews stay valid.
    occupied = project(target, comments=[note(destination, "existing")])
    right.write_text(" \n" + json.dumps(occupied, indent=2) + "\n")
    assert reviewed(sang, left, right, review(left, right, [explicit])) == right.read_bytes()


def check_preservation(sang, directory):
    left, right = directory / "input.json", directory / "output.json"
    left.write_text(json.dumps(project(function(0x10, "decode", "aa112233"))))
    opaque = b"123456789012345678901234567890.11111000"
    target = project(function(0x100, "sub_100", "aa112233", extra="#value"),
                     function(0x200, "unchanged", extra="#value"),
                     comments=[dict(note(0x200, "keep"), extra="#value")],
                     bookmarks=[dict(mark(0x200), extra="#value")],
                     extension={"amount": "#value"})
    original = json.dumps(target).encode().replace(b'"#value"', opaque)
    right.write_bytes(original)
    doc = review(left, right, [dict(before="0x10", after="0x100", decision="accept")])
    for output in (reviewed(sang, left, right, doc),
                   subprocess.check_output([sang, "transfer", left, right], timeout=30)):
        assert json.loads(output)["functions"][0]["name"] == "decode"
        assert output.count(opaque) == 5, "unrelated JSON values were rounded during transfer"


def check_selection(sang, directory):
    # Deliberately reverse the target order. Selection follows paired addresses,
    # never a table's visible order or the array index in either project.
    left, right = directory / "old.json", directory / "new.json"
    old, new, comments, decisions = [], [], [], []
    approved, expected = {}, []
    for i in range(1500):
        a, b = 0x1000 + i * 8, 0x8000 + i * 8
        name = f"reading_{i}"
        old.append(function(a, name, f"{i:08x}"))
        new.append(function(b, f"sub_{b:x}", f"{i:08x}"))
        comments.append(note(a + 1, name))
        if i % 3 != 2:
            decisions.append(dict(before=hex(a), after=hex(b), decision="accept" if i % 3 == 0 else "reject"))
        if i % 3 == 0:
            approved[hex(b)] = name
            expected.append(note(b + 1, name))
    left.write_text(json.dumps(project(*old, comments=comments)))
    right.write_text(json.dumps(project(*reversed(new))))
    result = json.loads(reviewed(sang, left, right, review(left, right, decisions)))
    assert result["comments"] == expected
    for row in new:
        if row["address"] in approved:
            row.update(original_name=row["name"], name=approved[row["address"]])
    assert result["functions"] == new[::-1]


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
        pairs = json.loads(subprocess.check_output([sang, "compare", left, right], timeout=30))["matched"]
        every = review(left, right, [decision(pair) for pair in pairs])
        assert json.loads(reviewed(sang, left, right, every)) == json.loads(run.stdout)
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
    binary = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        for test in (check, check_review, check_identity, check_preservation, check_selection):
            test(binary, Path(tmp))
    print("Transfer passed with default policy, explicit decisions, stale input refusal and exact opaque values")
