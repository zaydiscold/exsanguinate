"""Exercise exsanguinate compare against synthetic projects and an optional analyze input."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def project(*functions, processor="x86-64"):
    return {
        "bloodwork_project": 1,
        "format": "ELF64",
        "processor": processor,
        "functions": functions,
    }


def function(address, name, body=None, **fields):
    row = {
        "address": hex(address),
        "name": name,
        "import": False,
        "named_by_file": True,
        "references": [],
        "complete": body is not None,
        "c": "" if body is None else f"uint64_t {name}(void) {{ {body} }}",
    }
    return dict(row, **fields)


def call(site, target):
    return {"kind": "call", "at": hex(site), "to": hex(target)}


def run(sang, args, reject=False):
    result = subprocess.run([sang, *args], capture_output=True, timeout=60)
    if reject:
        assert result.returncode > 0 and not result.stdout and result.stderr, result
    else:
        assert result.returncode == 0 and not result.stderr, result
    return result.stdout


def compare(sang, directory, before, after):
    paths = [directory / "before.json", directory / "after.json"]
    for path, value in zip(paths, (before, after)):
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    result = json.loads(run(sang, ["compare", *paths]))
    assert result["bloodwork_version_comparison"] == 1
    old_seen = [
        *(pair["before"]["address"] for pair in result["matched"]),
        *(row["function"]["address"] for row in result["uncertain"] if row["side"] == "before"),
        *(row["address"] for row in result["removed"]),
    ]
    new_seen = [
        *(pair["after"]["address"] for pair in result["matched"]),
        *(row["function"]["address"] for row in result["uncertain"] if row["side"] == "after"),
        *(row["address"] for row in result["added"]),
    ]
    for source, actual in ((before, old_seen), (after, new_seen)):
        if isinstance(source, bytes):
            source = json.loads(source)
        expected = [int(row["address"], 16) for row in source["functions"]]
        assert sorted(expected) == sorted(int(value, 16) for value in actual), result
    return result


def check_matches(sang, directory):
    before = project(
        function(0x10, "stable", "return 5;", references=[call(0x12, 0x30), call(0x14, 0x50)]),
        function(0x20, "body_changed", "return 1;"),
        function(0x30, "old", bytes="0A0b"),
        function(0x40, "was_there"),
        function(0x50, "sub_50", "return 7;", named_by_file=False),
        function(0x60, "old_c", "return 16;"),
        function(0x70, "meta", "return 23;", annotations=[
            {"kind": "comment", "address": "0x71", "text": "café quoted \"text\""},
            {"kind": "bookmark", "address": "0x75", "text": "check"},
        ]),
        function(0x80, "ambiguous_call", "return 25;", references=[call(0x81, 0xFFF1)]),
        function(0x90, "putchar", **{"import": True}),
        function(0xA0, "calls_change", "return 88;", references=[call(0xA1, 0x30)]),
        function(0xB0, "metadata_change", "return 89;", annotations=["old text"]),
    )
    after = project(
        function(0x140, "was_added"),
        function(0x160, "new_c", "return 16;", c="uint64_t new_c (void)\n{\n  return 16;\n}"),
        function(0x130, "new", bytes="0a0B"),
        function(0x110, "stable", "return 5;", references=[call(0x114, 0x150), call(0x112, 0x130)]),
        function(0x20, "body_changed", "return 2;"),
        function(0x150, "sub_150", "return 7;", named_by_file=False),
        function(0x170, "meta", "return 23;", annotations=[
            {"text": "check", "address": "0x175", "kind": "bookmark"},
            {"text": "café quoted \"text\"", "address": "0x171", "kind": "comment"},
        ]),
        function(0x180, "ambiguous_call", "return 25;", references=[call(0x181, 0xFFF1)]),
        function(0x190, "putchar", **{"import": True}),
        function(0x1A0, "calls_change", "return 88;", references=[call(0x1A1, 0x150)]),
        function(0x1B0, "metadata_change", "return 89;", annotations=["new text"]),
    )
    result = compare(sang, directory, before, after)
    matched = {row["before"]["name"]: row for row in result["matched"]}
    assert len(matched) == 10 and not result["uncertain"], result
    assert [row["name"] for row in result["added"]] == ["was_added"], result
    assert [row["name"] for row in result["removed"]] == ["was_there"], result
    assert matched["stable"]["status"] == "unchanged" and matched["stable"]["moved"], matched
    assert matched["stable"]["calls"] == "unchanged", matched
    assert matched["body_changed"]["body"] == "changed" and not matched["body_changed"]["moved"], matched
    assert matched["old"]["basis"] == "bytes" and matched["old"]["renamed"], matched
    assert matched["old_c"]["basis"] == "normalized_c" and matched["old_c"]["renamed"], matched
    assert matched["sub_50"]["basis"] == "normalized_c" and not matched["sub_50"]["renamed"], matched
    assert matched["meta"]["annotations"] == "unchanged", matched
    assert matched["ambiguous_call"]["calls"] == matched["ambiguous_call"]["status"] == "uncertain", matched
    assert matched["putchar"]["before"]["import"] and matched["putchar"]["status"] == "uncertain", matched
    assert matched["calls_change"]["calls"] == matched["calls_change"]["status"] == "changed", matched
    assert matched["metadata_change"]["annotations"] == matched["metadata_change"]["status"] == "changed", matched


def check_desk_notes(sang, directory):
    def snapshot(base, comment="review", mark=True, noise="outside", offset=3, late="after nested"):
        doc = project(
            function(base + 8, "inner", "return 2;", end=hex(base + 12)),
            function(base + 32, "no_end", "return 3;"),
            function(base, "outer", "return 1;", end=hex(base + 24),
                     annotations=[dict(address=hex(base + 2), text="local")]),
            function(base + 24, "next", "return 4;", end=hex(base + 28)),
            function(base + 48, "external", end=hex(base + 52), **{"import": True}),
        )
        doc["comments"] = [
            {"address": hex(base + offset), "type": "end-of-line", "text": comment},
            {"address": hex(base + 15), "type": "end-of-line", "text": late},
            *[{"address": hex(base + gap), "type": "EOL", "text": noise}
              for gap in (-1, 8, 11, 28, 32, 33, 49)],
        ]
        doc["bookmarks"] = [dict(address=hex(base + 24), type="Note",
                                 category="Exsanguinate", description="")] if mark else []
        return doc

    before = snapshot(0x100)
    for options, changed in [
        ({"noise": "other"}, set()),
        ({"comment": "é edited"}, {"outer"}),
        ({"offset": 4}, {"outer"}),
        ({"offset": 12}, {"outer"}),
        ({"late": "changed after nested range"}, {"outer"}),
        ({"mark": False}, {"next"}),
        ({"comment": "edited", "mark": False}, {"outer", "next"}),
    ]:
        after = snapshot(0x200, **options)
        after["comments"].reverse()
        after["comments"] = [dict(reversed(list(row.items()))) for row in after["comments"]]
        result = compare(sang, directory, before, after)
        pairs = {row["before"]["name"]: row for row in result["matched"]}
        assert len(pairs) == 5 and all(row["moved"] for row in pairs.values()), result
        assert {name for name, row in pairs.items() if row["annotations"] == "changed"} == changed, result
        for name in ("outer", "inner", "next"):
            expected = "changed" if name in changed else "unchanged"
            assert pairs[name]["annotations"] == pairs[name]["status"] == expected, result
        assert pairs["no_end"]["annotations"] == pairs["external"]["annotations"] == "unavailable", result

    # A freshly analyzed input has no arrays until the first save.
    original = project(function(0x100, "example", "return 7;", end="0x110"))
    saved = dict(original, comments=[dict(address="0x100", type="end-of-line", text="first")], bookmarks=[])
    assert compare(sang, directory, original, saved)["matched"][0]["annotations"] == "changed"


def check_ambiguity(sang, directory):
    scenarios = [
        # Duplicate names and duplicate bodies provide no one-to-one evidence.
        (
            project(function(1, "dup", bytes="aabb"), function(2, "dup", bytes="aabb")),
            project(function(3, "dup", bytes="aabb"), function(4, "dup", bytes="aabb")),
            0, 4,
        ),
        # Distinct byte sequences can resolve duplicate names independently.
        (
            project(function(1, "dup", bytes="11"), function(2, "dup", bytes="22")),
            project(function(3, "dup", bytes="22"), function(4, "dup", bytes="11")),
            2, 0,
        ),
        # Resolving a pair by its name does not make the shared byte sequence unique.
        (
            project(function(1, "first", bytes="aabb"), function(2, "old", bytes="aabb")),
            project(function(3, "first", bytes="aabb"), function(4, "new", bytes="aabb")),
            1, 2,
        ),
        # Here exact names and exact bytes imply incompatible pairings.
        (
            project(function(1, "first", bytes="11"), function(2, "second", bytes="22")),
            project(function(3, "first", bytes="22"), function(4, "second", bytes="11")),
            0, 4,
        ),
        # Similar generated names or equal addresses are insufficient evidence.
        (
            project(function(1, "FUN_0001"), function(2, "file_alias", named_by_file=False)),
            project(function(1, "FUN_0001"), function(2, "file_alias", named_by_file=False)),
            0, 0,
        ),
        # Normalization preserves literal whitespace and the spacing of distinct operators.
        (
            project(function(1, "one", 'return consume("x  y");'), function(2, "two", "return a + +b;")),
            project(function(3, "three", 'return consume("x y");'), function(4, "four", "return a++b;")),
            0, 0,
        ),
        # An identical rendering cannot override differing exact bytes.
        (
            project(function(1, "one", "return 1;", bytes="11")),
            project(function(2, "two", "return 1;", bytes="22")),
            0, 2,
        ),
        # Incomplete C and cross-processor bytes cannot establish identity.
        (
            project(function(1, "one", "return 1;", complete=False)),
            project(function(2, "two", "return 1;", complete=False)),
            0, 0,
        ),
        (
            project(function(1, "one", bytes="11")),
            project(function(2, "two", bytes="11"), processor="aarch64"),
            0, 0,
        ),
    ]
    for before, after, matches, uncertain in scenarios:
        result = compare(sang, directory, before, after)
        assert len(result["matched"]) == matches and len(result["uncertain"]) == uncertain, result


def check_invalid(sang, directory):
    valid = directory / "valid.json"
    invalid = directory / "invalid.json"
    valid.write_text(json.dumps(project()))
    repeated = project(function(1, "a"), dict(function(1, "b"), address="0x0001"))
    for bad in ("{", "[]", '{"bloodwork_project":2,"functions":[]}', json.dumps(repeated),
                json.dumps(project(function(1, "a", bytes="xyz"))),
                json.dumps(dict(project(), comments={})),
                json.dumps(dict(project(), bookmarks=[{"address": "bad"}])),
                json.dumps(project(function(1, "a", references={}))),
                json.dumps(project(function(1, "a", references=[call(0, 2)])))):
        invalid.write_text(bad)
        run(sang, ["compare", invalid, valid], reject=True)
        run(sang, ["compare", valid, invalid], reject=True)
    run(sang, ["compare", valid], reject=True)
    run(sang, ["compare", directory, valid], reject=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    parser.add_argument("sample", type=Path, nargs="?")
    args = parser.parse_args()
    sang = args.sang.resolve()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        check_matches(sang, directory)
        check_desk_notes(sang, directory)
        check_ambiguity(sang, directory)
        check_invalid(sang, directory)
        if args.sample:
            data = run(sang, ["analyze", args.sample])
            result = compare(sang, directory, data, data)
            assert result["matched"], result
            assert all(
                not row["moved"] and row["status"] != "changed"
                and row["before"]["address"] == row["after"]["address"]
                for row in result["matched"]
            ), result
    print("Version comparison passed")


if __name__ == "__main__":
    main()
