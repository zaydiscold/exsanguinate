"""Check standalone SVG graphs. Pass an optional local fixture to exercise sang analyze."""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys
import xml.etree.ElementTree as ET

SVG = "{http://www.w3.org/2000/svg}"


def check(sang, path, fixture=None):
    def graph(query, valid=True):
        p = subprocess.run([sang, "graph", path, query], capture_output=True, timeout=10)
        if valid and (p.returncode or p.stderr):
            raise SystemExit(f"graph failed for {query!r}: {p.stderr!r}")
        if not valid and (p.returncode == 0 or p.stdout or not p.stderr):
            raise SystemExit(f"invalid project produced unexpected output {p!r}")
        return p.stdout

    def verify(function):
        raw = graph(function["name"])
        assert raw == graph(function["address"]) == graph(str(int(function["address"], 16)))
        root = ET.fromstring(raw)
        assert root.tag == SVG + "svg" and root.findtext(SVG + "title") == function["name"]
        assert not root.findall(".//" + SVG + "script")
        assert not any("href" in k for el in root.iter() for k in el.attrib)
        cards = root.findall(SVG + "g")
        rows = sorted(function["blocks"], key=lambda row: int(row["start"], 16))
        index = {row["start"]: i for i, row in enumerate(rows)}
        assert [g.findtext(SVG + "text") for g in cards] == [r["start"] for r in rows]
        assert len({g.get("transform") for g in cards}) == len(rows)
        paths = root.findall(SVG + "path")
        expected = Counter((i, index[dest]) for i, r in enumerate(rows) for dest in r["next"])
        actual = Counter((int(e.get("data-from")), int(e.get("data-to"))) for e in paths)
        assert expected == actual, (expected, actual)
        for e in paths:
            assert e.get("marker-end") == "url(#arrow)"
            if int(e.get("data-from")) >= int(e.get("data-to")):
                assert e.get("d").count("H") == 2 and "V" in e.get("d")
        return raw

    rows = [
        {"start": "0x10", "end": "0x14", "next": ["0x14", "0x20"]},
        {"start": "0x14", "end": "0x18", "next": ["0x14", "0x18"]},
        {"start": "0x18", "end": "0x20", "next": ["0x10", "0x20"]},
        {"start": "0x20", "end": "0x24", "next": []},
    ]
    fn = {"name": "sum<&> café </title><script/>", "address": "0x10", "blocks": rows}

    def write(*functions):
        path.write_text(json.dumps({"bloodwork_project": 1, "functions": functions}))

    write(fn)
    svg = verify(fn)
    write(dict(fn, blocks=rows[::-1]))
    assert graph("0x10") == svg
    graph("missing", False)
    write(fn, fn)
    graph(fn["name"], False)
    for blocks in ([], rows * 2, rows * 33, [dict(rows[0], next=["0x10"] * 257)],
                   [dict(rows[0], end="0x10")], [dict(rows[0], next=["0x19"])],
                   [dict(rows[0], next=[1])], [dict(rows[0], start="bad")]):
        write(dict(fn, blocks=blocks))
        graph("0x10", False)
    for bad in ("{", "{}", '{"bloodwork_project":2,"functions":[]}'):
        path.write_text(bad)
        graph("0x10", False)
    if fixture:
        raw = subprocess.check_output([sang, "analyze", fixture], timeout=30)
        path.write_bytes(raw)
        functions = json.loads(raw)["functions"]
        selected = next(f for f in functions if len(f.get("blocks", [])) > 1)
        verify(selected)
        print("Verified analyzed function", selected["name"])
    print("SVG nodes, edges, loops, lookup, ordering, escaping and malformed input passed")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        check(sys.argv[1], Path(tmp) / "fixture.json", *sys.argv[2:])
