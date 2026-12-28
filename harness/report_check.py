"""Exercise the native report command on synthetic version 1 projects."""

import csv
import io
import json
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path


class ReportHTML(HTMLParser):
    """Read document landmarks and cells while rejecting active or external content."""

    allowed_tags = {
        "html", "head", "meta", "title", "style", "body", "main", "header", "h1",
        "p", "code", "i", "div", "table", "caption", "thead", "tbody", "tr", "th", "td",
    }
    text_tags = {"title", "h1", "caption", "th", "td", "p", "style"}

    def __init__(self, raw: bytes):
        super().__init__()
        self.doctype = None
        self.tags = {}
        self.text = {}
        self.rows = []
        self.stack = []
        self.feed(raw.decode("utf-8"))
        self.close()
        assert not self.stack
        assert self.doctype == "doctype html"
        assert self.tags["html"] == [{"lang": "en"}]
        assert {"charset": "utf-8"} in self.tags["meta"]
        assert any(meta.get("http-equiv") == "Content-Security-Policy" and
                   "default-src 'none'" in meta.get("content", "") for meta in self.tags["meta"])
        assert len(self.tags["main"]) == 1
        assert all(attrs.get("scope") == "col" for attrs in self.tags["th"])
        scroll, = self.tags["div"]
        assert scroll["tabindex"] == "0" and scroll["role"] == "region" and scroll["aria-label"]
        stylesheet, = self.text["style"]
        assert "@media print" in stylesheet and "table-header-group" in stylesheet
        assert "url(" not in stylesheet and "@import" not in stylesheet

    def handle_decl(self, decl):
        self.doctype = decl.lower()

    def handle_starttag(self, tag, attrs):
        assert tag in self.allowed_tags, tag
        assert not any(name in {"href", "src", "srcset"} or name.startswith("on") for name, _ in attrs)
        self.tags.setdefault(tag, []).append(dict(attrs))
        if tag != "meta":
            self.stack.append((tag, []))
        if tag == "tr" and self.stack[-2][0] == "tbody":
            self.rows.append([])

    def handle_endtag(self, tag):
        opened, parts = self.stack.pop()
        assert opened == tag
        value = "".join(parts)
        if tag in self.text_tags:
            self.text.setdefault(tag, []).append(value)
        if tag == "td":
            self.rows[-1].append(value)

    def handle_data(self, value):
        for tag, parts in self.stack:
            if tag in self.text_tags:
                parts.append(value)


def check(exsanguinate: Path, directory: Path, baseline: Path | None = None) -> None:
    path = directory / "project.json"
    comment = 'α, "quoted"\r\nsecond line'
    ranges = [{"start": "0x10", "end": "0x14"}]
    children = [{"kind": "display_settings", "format": "hex"}]
    refs = [
        {"at": "0x10", "to": "0x20", "kind": "call", "operand": 0, "primary": True},
        {"at": "0x20", "to": "0x10", "kind": "data", "operand": -1},
    ]
    project = {
        "bloodwork_project": 1,
        "name": "synthetic",
        "source": "ghidra_xml",
        "language": "x86:LE:64:default",
        "entry": "0x10",
        "sidecar_sha256": "0" * 64,
        "functions": [
            {"address": "0x20", "name": "second", "import": True, "references": [refs[1]]},
            {"address": "ram:0010", "name": "first", "import": False, "ranges": ranges,
             "references": [refs[0]]},
        ],
        "defined_data": [
            {"address": "0x23", "datatype": "word", "datatype_namespace": "/types",
             "size": "2", "value": "42", "children": children}
        ],
        "references": refs,
        "symbols": [{"address": "0x10", "name": "first", "kind": "function"}],
        "labels": [{"address": "0x11", "name": "local", "namespace": "synthetic"}],
        "bookmarks": [{"address": "0x10", "type": "Note", "category": "test", "description": "ok"}],
        "comments": [{"address": "0x10", "type": "EOL", "text": comment}],
        "regions": [{"address": "0x10", "name": ".text", "size": 32, "code": True, "writable": False}],
        "strings": [
            {"address": "0xffffffffffffffff", "text": "top", "utf16": False},
            {"file_offset": 43, "text": "unmapped", "utf16": True},
        ],
    }

    def set_project(data: dict | bytes) -> None:
        if path.exists():
            path.chmod(0o600)
        raw = json.dumps(data, ensure_ascii=False, indent=2).encode() if isinstance(data, dict) else data
        path.write_bytes(raw)
        path.chmod(0o400)

    def run(*args: str | Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [exsanguinate, "report", *args], capture_output=True, timeout=5, cwd=directory
        )

    def output(table: str, *args: str, compare_baseline: bool = True) -> bytes:
        before = path.read_bytes(), path.stat().st_mtime_ns, set(directory.iterdir())
        result = run(path, table, *args)
        assert result.returncode == 0 and not result.stderr, (table, args, result)
        assert before == (path.read_bytes(), path.stat().st_mtime_ns, set(directory.iterdir()))
        if baseline is not None and compare_baseline and "html" not in args:
            prior = subprocess.run(
                [baseline, "report", path, table, *args], capture_output=True, timeout=5, cwd=directory
            )
            assert (prior.returncode, prior.stdout, prior.stderr) == (0, result.stdout, b""), (table, args)
        return result.stdout

    def html(table: str, *args: str) -> ReportHTML:
        return ReportHTML(output(table, "--format", "html", *args))

    def rows(table: str, *args: str) -> list:
        return json.loads(output(table, *args))

    def check_error(args: tuple, status: int, diagnostic: bytes) -> None:
        result = run(*args)
        assert (result.returncode, result.stdout) == (status, b""), (args, result)
        assert diagnostic in result.stderr, (args, result.stderr)

    result = run("--help")
    assert result.returncode == 0 and not result.stderr
    assert b"--range START END" in result.stdout and b"--format json|csv|html" in result.stdout
    check_error((), 2, b"usage:")
    set_project(project)
    assert [row["name"] for row in rows("functions")] == ["second", "first"]
    filtered, = rows("functions", "--format", "json", "--range", "0X10", "ram:0010",
                     "--fields", "name,ranges,prototype,import,address")
    assert tuple(filtered) == ("name", "ranges", "prototype", "import", "address")
    assert filtered == {"name": "first", "ranges": ranges, "prototype": None,
                        "import": False, "address": "ram:0010"}
    assert rows("functions", "--range", "0x11", "0x1f") == []
    assert rows("defined-data", "--fields", "datatype_namespace,children,size,value") == [
        {"datatype_namespace": "/types", "children": children, "size": "2", "value": "42"}
    ]
    assert rows("references", "--range", "10", "10", "--fields", "at,to,operand,primary") == [
        {key: refs[0][key] for key in ("at", "to", "operand", "primary")}
    ]
    assert rows("symbols", "--fields", "name,kind") == [{"name": "first", "kind": "function"}]
    assert rows("labels", "--fields", "name,namespace") == [{"name": "local", "namespace": "synthetic"}]
    assert rows("bookmarks") == project["bookmarks"]
    assert rows("comments") == project["comments"]
    assert rows("memory", "--fields", "size,code,writable") == [{"size": 32, "code": True, "writable": False}]
    assert rows("strings", "--fields", "text,address") == [
        {"text": "top", "address": "0xffffffffffffffff"},
        {"text": "unmapped", "address": None},
    ]
    assert rows("strings", "--range", "FFFFFFFFFFFFFFFF", "0xffffffffffffffff", "--fields", "text") == [
        {"text": "top"}
    ]
    assert rows("source", "--fields", "name,source,entry,sidecar_sha256") == [
        {"name": "synthetic", "source": "ghidra_xml", "entry": "0x10", "sidecar_sha256": "0" * 64}
    ]

    csv_bytes = output("comments", "--fields", "text,address", "--format", "csv")
    assert csv_bytes == '"text","address"\r\n"α, ""quoted""\r\nsecond line","0x10"\r\n'.encode()
    assert list(csv.reader(io.StringIO(csv_bytes.decode(), newline=""))) == [
        ["text", "address"], [comment, "0x10"]
    ]
    assert output("comments", "--fields", "text,address", "--format", "csv",
                  "--range", "11", "11") == b'"text","address"\r\n'
    csv_bytes = output("functions", "--range", "10", "10",
                       "--fields", "ranges,prototype,import", "--format", "csv")
    header, cells = csv.reader(io.StringIO(csv_bytes.decode(), newline=""))
    assert header == ["ranges", "prototype", "import"]
    assert json.loads(cells[0]) == ranges and cells[1:] == ["", "false"]

    report = html("functions", "--fields", "name,import,address")
    assert report.text["title"] == report.text["h1"] == ["Functions report · synthetic"]
    assert report.text["caption"] == ["Functions"]
    assert report.text["th"] == ["name", "import", "address"]
    assert report.rows == [["second", "true", "0x20"], ["first", "false", "ram:0010"]]

    report = html("functions", "--range", "0X10", "ram:0010",
                  "--fields", "name,ranges,prototype,import")
    assert report.text["p"] == ["Address range 0x10 to 0x10 (inclusive)"]
    assert report.text["th"] == ["name", "ranges", "prototype", "import"]
    (name, range_cell, prototype, imported), = report.rows
    assert report.tags["i"] == [{"class": "null"}]
    assert (name, prototype, imported) == ("first", "null", "false")
    assert json.loads(range_cell) == ranges

    report = html("functions", "--fields", "name,address", "--range", "11", "1f")
    assert report.text["th"] == ["name", "address"] and not report.rows
    assert report.text["p"] == ["Address range 0x11 to 0x1f (inclusive)", "No matching records."]
    report = html("strings", "--range", "FFFFFFFFFFFFFFFF", "0xffffffffffffffff", "--fields", "text")
    assert report.rows == [["top"]]
    assert report.text["p"] == [
        "Address range 0xffffffffffffffff to 0xffffffffffffffff (inclusive)"
    ]
    assert html("references", "--range", "10", "10", "--fields", "to,at").rows == [["0x20", "0x10"]]

    markup = """α </title><img src="https://example.invalid/x" onerror="ignored"> & 'quotes'"""
    multiline = markup + "\r\nsecond line\x00"
    nested = [{"text": markup}]
    set_project(dict(
        project, name=markup,
        comments=[{"address": "0x10", "type": None, "text": multiline}],
        defined_data=[{"address": "0x10", "datatype": "", "children": nested}],
    ))
    raw = output("comments", "--format", "html", "--fields", "text,type,address")
    assert all(entity in raw for entity in (b"&lt;/title&gt;&lt;img", b"&quot;", b"&amp;", b"&#39;"))
    report = ReportHTML(raw)
    assert report.text["title"] == report.text["h1"] == [f"Comments report · {markup}"]
    assert report.rows == [[markup + "\r\nsecond line\\u0000", "null", "0x10"]]
    assert report.tags["i"] == [{"class": "null"}]
    report = html("defined-data", "--fields", "value,datatype,children")
    missing, empty, children_cell = report.rows[0]
    assert (missing, empty) == ("null", "") and json.loads(children_cell) == nested
    assert html("source", "--fields", "name").rows == [[markup]]

    fallback = dict(project)
    del fallback["references"], fallback["symbols"]
    set_project(fallback)
    assert rows("references", "--fields", "at,to") == [
        {key: row[key] for key in ("at", "to")} for row in reversed(refs)
    ]
    assert rows("symbols", "--fields", "name") == [{"name": "local"}]
    assert html("symbols", "--fields", "name").rows == [["local"]]
    set_project(dict(project, references=[], symbols=[]))
    assert rows("references") == [] and rows("symbols") == []

    for arguments, diagnostic in (
        (("missing",), b"UnknownTable"),
        (("functions", "--name"), b"UnknownOption"),
        (("functions", "--range", "10"), b"MissingValue"),
        (("functions", "--range", "20", "10"), b"BadRange"),
        (("functions", "--range", "io:10", "20"), b"BadRange"),
        (("functions", "--range", "", "20"), b"BadRange"),
        (("functions", "--range", "0x10000000000000000", "20"), b"BadRange"),
        (("functions", "--range", "a", "b", "--range", "a", "b"), b"DuplicateOption"),
        (("source", "--range", "10", "10"), b"BadRange"),
        (("comments", "--fields"), b"MissingValue"),
        (("comments", "--fields", "name"), b"UnknownField"),
        (("comments", "--fields", "text,"), b"UnknownField"),
        (("comments", "--fields", "text,text"), b"DuplicateField"),
        (("comments", "--fields", "text", "--fields", "type"), b"DuplicateOption"),
        (("comments", "--format"), b"MissingValue"),
        (("comments", "--format", "tsv"), b"BadFormat"),
        (("comments", "--format", "csv", "--format", "json"), b"DuplicateOption"),
        (("comments", "--format", "html", "--format", "csv"), b"DuplicateOption"),
    ):
        check_error((path, *arguments), 2, diagnostic)

    for data, diagnostic in (
        (b'{"broken":', b"invalid JSON"),
        (b'[]', b"InvalidProject"),
        (b'{"bloodwork_project":1,"functions":[],"strings":[],"strings":[]}', b"InvalidProject"),
        (dict(project, bloodwork_project=2), b"InvalidProject"),
        (dict(project, strings={}), b"InvalidProject"),
        (dict(project, functions=[project["functions"][0], {"address": "bad address"}]), b"InvalidProject"),
        (b'{"bloodwork_project":1,"strings":[],"functions":[{"address":"0x10","address":"0x20"}]}',
         b"InvalidProject"),
    ):
        set_project(data)
        check_error((path, "functions", "--range", "20", "20"), 1, diagnostic)
        check_error((path, "functions", "--format", "html"), 1, diagnostic)

    set_project(dict(project, references=[{"at": "0x01", "to": False}]))
    check_error((path, "references", "--range", "20", "20"), 1, b"InvalidProject")
    set_project({"bloodwork_project": 1, "functions": [], "strings": []})
    for table in ("functions", "defined-data", "references", "symbols", "labels",
                  "bookmarks", "comments", "memory", "strings"):
        assert output(table) == b"[]\n"
        report = html(table)
        assert not report.rows and report.text["p"] == ["No matching records."]
        csv_header, = csv.reader(io.StringIO(output(table, "--format", "csv").decode(), newline=""))
        assert report.text["th"] == csv_header
    assert html("source", "--fields", "name").rows == [["null"]]

    symlink = directory / "link.json"
    symlink.symlink_to(path)
    for unsuitable in (symlink, directory / "missing.json", directory):
        check_error((unsuitable, "functions"), 2, b"exsanguinate report:")

    xml = directory / "program.xml"
    xml.write_text("""<PROGRAM NAME="synthetic" EXE_FORMAT="Raw Binary" IMAGE_BASE="23">
  <DATA>
    <DEFINED_DATA ADDRESS="23" DATATYPE="word" DATATYPE_NAMESPACE="/types" SIZE="2" VALUE="42">
      <DISPLAY_SETTINGS FORMAT="hex"/>
    </DEFINED_DATA>
  </DATA>
  <MARKUP>
    <MEMORY_REFERENCE ADDRESS="23" TO_ADDRESS="30" OPERAND_INDEX="0x1"
                      USER_DEFINED="n" PRIMARY="y" BASE_ADDRESS="2f"/>
  </MARKUP>
</PROGRAM>
""", encoding="utf-8")
    imported = subprocess.run(
        [exsanguinate, "import-xml", xml], capture_output=True, timeout=5, cwd=directory
    )
    assert imported.returncode == 0 and not imported.stderr, imported
    set_project(imported.stdout)
    assert rows("defined-data", "--range", "23", "23",
                "--fields", "address,datatype,datatype_namespace,size,value,children") == [
        {"address": "0x23", "datatype": "word", "datatype_namespace": "/types",
         "size": "2", "value": "42", "children": children}
    ]

    fields = "at,to,operand,operand_index,user_defined,primary,base_address"
    args = ("references", "--fields", fields)
    assert json.loads(output(*args, compare_baseline=False)) == [
        {"at": "0x23", "to": "0x30", "operand": None, "operand_index": "0x1",
         "user_defined": "n", "primary": "y", "base_address": "0x2f"}
    ]
    csv_refs = output(*args, "--format", "csv", compare_baseline=False)
    cells = ["0x23", "0x30", "", "0x1", "n", "y", "0x2f"]
    assert list(csv.reader(io.StringIO(csv_refs.decode(), newline=""))) == [fields.split(","), cells]
    assert html(*args).rows == [["0x23", "0x30", "null", "0x1", "n", "y", "0x2f"]]
    assert "operand_index" not in rows("references")[0]

    print("Report checks passed for all ten tables, JSON, CSV and HTML, filters, and rejected inputs")
    if baseline is not None:
        print("All exercised pre-existing JSON and CSV outputs match the baseline byte for byte")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit(f"usage: {sys.argv[0]} /path/to/exsanguinate [baseline-exsanguinate]")
    baseline = Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else None
    with tempfile.TemporaryDirectory() as temp:
        check(Path(sys.argv[1]).resolve(), Path(temp), baseline)
