"""Exercise native typeview with a synthetic packed database and installed Ghidra archives."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zlib

BASE = Path("/Applications/ghidra_12.0.3/Ghidra/Features/Base/data")
PAYLOAD = re.compile(rb"<div hidden id='payload'>([A-Za-z0-9+/=]+)</div><script>(.*?)</script>", re.S)
LITERAL = '</script><img id="unexpected" src="https://invalid.example/"> café'
LEAF = 0x0100000000000001
WRAPPER = 0x0100000000000002
POINTER = 0x0400000000000001
ENUM = 0x0800000000000001
FUNCTION = 0x0600000000000001


def string(value):
    if value is None:
        return struct.pack(">i", -1)
    raw = value.encode()
    return struct.pack(">I", len(raw)) + raw


def leaf(block, rows, fixed=False):
    data = bytearray(block - 5)
    struct.pack_into(">BIii", data, 0, 2 if fixed else 1, len(rows), -1, -1)
    end = len(data)
    position = 13
    for key, record in rows:
        struct.pack_into(">Q", data, position, key)
        if fixed:
            data[position + 8:position + 8 + len(record)] = record
            position += 8 + len(record)
        else:
            end -= len(record)
            data[end:end + len(record)] = record
            struct.pack_into(">IB", data, position + 8, end, 0)
            position += 13
    assert position <= end
    return data


def pack_archive(data, name=b"Synthetic caf\xc3\xa9", content=b"Archive"):
    header = (struct.pack(">QI", 0x2E30212634E92C20, 1)
              + struct.pack(">H", len(name)) + name
              + struct.pack(">H", len(content)) + content
              + struct.pack(">IQ", 0, len(data)))
    compressor = zlib.compressobj(wbits=-15)
    compressed = compressor.compress(data) + compressor.flush()
    zip_header = struct.pack("<IHHHIIIIHH", 0x04034B50, 20, 0x0808, 8,
                             0, 0, 0, 0, 11, 0)
    tail = struct.pack("<IIII", 0x08074B50, zlib.crc32(data), len(compressed), len(data))
    return b"\xac\xed\x00\x05\x77" + bytes([len(header)]) + header + zip_header + b"FOLDER_ITEM" + compressed + tail


def fixture(empty=False):
    def composite(name, kind, category, length, count):
        fixed = struct.pack(">BQiiiQQQQii", kind, category, length, 4, count, 0, 0, 0, 0, -1, -1)
        return string(name) + string(LITERAL) + fixed

    member = (struct.pack(">QiQ", WRAPPER, 4, POINTER) + string("child")
              + string(LITERAL) + struct.pack(">ii", 4, 1))
    tables = [
        ("Categories", 0, [4, 3], [(1, string("dir") + struct.pack(">Q", 0)),
                                   (2, string("café/x") + struct.pack(">Q", 1)),
                                   (3, string("empty") + struct.pack(">Q", 0))], False),
        ("Composite Data Types", 6, [4, 4, 6, 3, 2, 2, 2, 3, 3, 3, 3, 2, 2],
         [(LEAF, composite("Child", 1, 2, 4, 0)),
          (WRAPPER, composite("Root", 0, 1, 8, 2))], False),
        ("Component Data Types", 0, [3, 2, 3, 4, 4, 2, 2],
         [(1, member), (2, struct.pack(">QiQ", WRAPPER, 0, LEAF)
                        + string("direct") + string(None) + struct.pack(">ii", 4, 0))], False),
        ("Pointers", 2, [3, 3, 0], [(POINTER, struct.pack(">QQB", LEAF, 2, 4))], True),
        ("Enumeration Data Types", 1, [4, 4, 3, 0, 3, 3, 3, 3],
         [(ENUM, string("Mode") + string(None) + struct.pack(">QBQQQQ", 0, 8, 0, 0, 0, 0))], False),
        ("Enumeration Values", 1, [4, 3, 3, 4],
         [(1, string("Large") + struct.pack(">qQ", 2**63 - 1, ENUM) + string(LITERAL))], False),
        ("Function Definitions", 2, [4, 4, 3, 3, 0, 0, 3, 3, 3, 3],
         [(FUNCTION, string("Transform") + string(None)
           + struct.pack(">QQBBQQQQ", 0, LEAF, 0, 0, 0, 0, 0, 0))], False),
        ("Function Parameters", 1, [3, 3, 4, 4, 2, 2],
         [(1, struct.pack(">QQ", FUNCTION, POINTER) + string("input")
           + string(None) + struct.pack(">ii", 0, 4))], False),
    ]
    block = 4096
    records = []
    pages = [bytes([9]) + struct.pack(">IBI", 5, 1, 1), None]
    for name, version, columns, rows, fixed in tables:
        if empty:
            rows = []
        root = len(pages) if rows else -1
        record = (string(name) + struct.pack(">IiBI", version, root, 3, len(columns))
                  + bytes(columns) + struct.pack(">IiqI", 0, -1, 0, len(rows)))
        records.append((len(records), record))
        if rows:
            pages.append(leaf(block, rows, fixed))
    pages[1] = leaf(block, records)
    header = struct.pack(">QQIIiI", 0x2F30312C34292C2A, 1, 1, block, -1, 0)
    data = header.ljust(block, b"\0")
    for index, page in enumerate(pages):
        data += (struct.pack(">BI", 0, index) + page).ljust(block, b"\0")
    return pack_archive(data)


def run(binary, *args, status=0):
    result = subprocess.run([binary, *args], capture_output=True, timeout=60)
    assert result.returncode == status, (args, result.returncode, result.stderr[:800])
    if status:
        assert not result.stdout and result.stderr, (args, result)
    return result.stdout


def decode(html):
    payload, script = PAYLOAD.search(html).groups()
    digest = base64.b64encode(hashlib.sha256(script).digest())
    assert b"script-src 'sha256-" + digest + b"'" in html
    assert b"default-src 'none'" in html
    assert html.count(b"<script>") == 1 and html.count(b"</script>") == 1
    assert LITERAL.encode() not in html and b"innerHTML" not in script
    assert b"textContent" in script
    return json.loads(base64.b64decode(payload, validate=True)), script


def synthetic(binary, directory):
    archive = directory / "synthetic.gdt"
    archive.write_bytes(fixture())
    html = run(binary, "typeview", archive)
    data, script = decode(html)
    assert data["archive"] == "Synthetic café"
    assert data["categories"] == [
        {"path": "/", "parent": None}, {"path": "/dir", "parent": "/"},
        {"path": "/dir/café\\/x", "parent": "/dir"}, {"path": "/empty", "parent": "/"},
    ]
    assert {(t["name"], t["kind"]) for t in data["types"]} == {
        ("Child", "union"), ("Root", "struct"), ("Child *", "pointer"),
        ("Mode", "enum"), ("Transform", "function"),
    }
    root = next(t for t in data["types"] if t["name"] == "Root")
    assert (root["size"], root["alignment"], root["comment"]) == (8, 4, LITERAL)
    fields = [item["field"] for item in data["members"] if item["parent"] == root["id"]]
    assert [(f["name"], f["offset"], f["length"], f["type_id"]) for f in fields] == [
        ("direct", 0, 4, f"{LEAF:#018x}"), ("child", 4, 4, f"{POINTER:#018x}"),
    ]
    assert {row.get("value") for row in data["details"]} == {str(2**63 - 1), None}
    assert next(row for row in data["details"] if "type" in row)["type"] == "Child *"
    assert html == run(binary, "typeview", archive)
    archive.write_bytes(fixture(empty=True))
    empty, _ = decode(run(binary, "typeview", archive))
    assert empty["types"] == [] and empty["categories"] == [{"path": "/", "parent": None}]
    archive.write_bytes(fixture()[:-7])
    run(binary, "typeview", archive, status=2)
    archive.write_bytes(pack_archive(b"", content=b"Program"))
    run(binary, "typeview", archive, status=2)
    run(binary, "typeview", status=2)
    run(binary, "typeview", archive, "--extra", status=2)
    return data, script



NODE_RUNTIME = """
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {data, script, literal} = JSON.parse(fs.readFileSync(0, 'utf8'));
class Node {
    constructor(tag) {
        this.tag = tag;
        this.children = [];
        this.listeners = new Map();
        this.attributes = new Map();
        this.value = '';
        this.own = '';
    }
    set textContent(value) { this.own = String(value); this.children = []; }
    get textContent() { return this.own + this.children.map(node => node.textContent).join(' '); }
    appendChild(node) { this.children.push(node); return node; }
    replaceChildren() { this.own = ''; this.children = []; }
    addEventListener(name, callback) { this.listeners.set(name, callback); }
    setAttribute(name, value) { this.attributes.set(name, value); }
    focus() { this.focused = true; }
    emit(name) { this.listeners.get(name)({button: 0, preventDefault() {}}); }
    find(tag) { return this.children.flatMap(node => [
        ...(node.tag === tag ? [node] : []), ...node.find(tag)
    ]); }
}
const elements = Object.fromEntries('payload meta query kind category results previous next count detail'
    .split(' ').map(id => [id, new Node('div')]));
const here = {hash: ''};
const window = new Node('window');
elements.payload.textContent = Buffer.from(JSON.stringify(data)).toString('base64');
vm.runInNewContext(script, {
    document: {getElementById: id => elements[id], createElement: tag => new Node(tag)},
    window, location: here, history: {pushState: (_, title, hash) => { here.hash = hash; }},
    TextDecoder, Uint8Array, atob: value => Buffer.from(value, 'base64').toString('binary')
});
const {query, kind, category, results, detail} = elements;
const paths = () => results.find('button').map(button => button.own);
query.value = '/DIR/ROOT';
query.emit('input');
assert.deepEqual(paths(), ['/dir/Root']);
results.find('button')[0].emit('click');
assert.equal(detail.find('h1')[0].textContent, 'Root');
assert(detail.textContent.includes(literal));
assert.equal(detail.find('img').length, 0);
const pointer = detail.find('a').find(link => link.textContent === 'Child *');
assert(pointer);
pointer.emit('click');
assert.equal(detail.find('h1')[0].textContent, 'Child *');
detail.find('a')[0].emit('click');
assert.equal(detail.find('h1')[0].textContent, 'Child');
here.hash = pointer.href;
window.emit('hashchange');
assert.equal(detail.find('h1')[0].textContent, 'Child *');
query.value = '';
category.value = '/dir';
category.emit('change');
assert.equal(paths().length, 3);
kind.value = 'union';
kind.emit('change');
assert.equal(paths().length, 1);
assert(paths()[0].endsWith('/Child'));
category.value = '/empty';
category.emit('change');
assert.equal(paths().length, 0);
"""


def check_script(data, script):
    result = subprocess.run(
        ["node", "-e", NODE_RUNTIME],
        input=json.dumps(dict(data=data, script=script.decode(), literal=LITERAL)),
        text=True, capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


def real(binary, root, all_archives):
    cases = [
        ("typeinfo/rust/rust-common.gdt", "/rust-common-types.h", "String", "struct", 24,
         [("data_ptr", 0, 8), ("size", 8, 8), ("capacity", 16, 8)]),
        ("pcodetest/EmuTesting.gdt", "/", "FunctionInfo", "struct", 12,
         [("name", 0, 4), ("func", 4, 4), ("numTest", 8, 4)]),
        ("typeinfo/generic/generic_clib.gdt", None, "pthread_attr_t", "union", 36,
         [("__size", 0, 36), ("__align", 0, 4)]),
    ]
    for rel, category, name, kind, size, expected in cases:
        data, _ = decode(run(binary, "typeview", root / rel))
        entry, = [t for t in data["types"] if t["name"] == name and t["kind"] == kind
                  and (category is None or t["category"] == category)]
        fields = [item["field"] for item in data["members"] if item["parent"] == entry["id"]]
        assert entry["size"] == size
        assert [(m["name"], m["offset"], m["length"]) for m in fields] == expected
        ids = {t["id"] for t in data["types"]}
        assert len(ids) == len(data["types"])
        assert any(m["type_id"] in ids for m in fields)
    if all_archives:
        for archive in sorted(root.rglob("*.gdt")):
            data, _ = decode(run(binary, "typeview", archive))
            summaries = json.loads(run(binary, "types", archive))
            assert {row["id"]: row["size"] for row in summaries} == {
                row["id"]: row["size"] for row in data["types"] if row["kind"] in {"union", "struct"}
            }, archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--root", type=Path, default=BASE)
    parser.add_argument("--synthetic-only", action="store_true")
    parser.add_argument("--runtime", action="store_true", help="exercise the bundled JavaScript with Node")
    parser.add_argument("--all", action="store_true", help="also compare composites in every installed archive")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sanguinate-typeview-") as directory:
        data, script = synthetic(options.binary.resolve(), Path(directory))
        if options.runtime:
            check_script(data, script)
    if not options.synthetic_only:
        real(options.binary.resolve(), options.root, options.all)
    print("Type viewer passed packed archive, content safety, layout and navigation data checks")


if __name__ == "__main__":
    main()
