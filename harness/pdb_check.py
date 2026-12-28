"""Compare MSF 7 PDB metadata against LLVM on C code compiled for this check."""

import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
HEADER = """enum Shade { SHADE_NEG = -7, SHADE_POS = 42 };
union Pair { int low; long long wide; };
struct Sample {
    enum Shade shade;
    union Pair pair;
    unsigned flags : 3;
    char bytes[5];
};
static __declspec(noinline) int from_header(int value) { return value * 3; }
"""
MAIN = """#include "sample types.h"
int twice(struct Sample *sample);
volatile struct Sample input = { SHADE_POS, { 9 }, 3, { 1, 2, 3, 4, 5 } };
int entry(void) { return twice((struct Sample *)&input); }
"""
WORKER = """#include "sample types.h"
int twice(struct Sample *sample) {
    return from_header(sample->shade) + sample->pair.low + sample->flags + sample->bytes[2];
}
"""


def tool(name, env):
    configured = os.environ.get(env)
    if configured:
        return configured
    brew = Path("/opt/homebrew/opt/llvm/bin") / name
    if brew.is_file():
        return str(brew)
    found = shutil.which(name)
    if not found:
        raise SystemExit(f"{name} is required (or set {env})")
    return found


def run(cwd, *args):
    return subprocess.check_output(args, cwd=cwd, text=True)


def fixture(cwd, clang, linker, target, page, large):
    (cwd / "sample types.h").write_text(HEADER, encoding="utf-8")
    (cwd / "main.c").write_text(MAIN, encoding="utf-8")
    worker = WORKER
    if large:
        for i in range(90):
            worker += (f"struct Item{i} {{ int a{i}; char b{i}[{i + 2}]; }};\n"
                       f"struct Item{i} item{i};\n")
    (cwd / "worker source.c").write_text(worker, encoding="utf-8")
    run(cwd, clang, f"--target={target}-pc-windows-msvc", "-g", "-gcodeview",
        "-fno-stack-protector", "-c", "main.c", "worker source.c")
    run(cwd, linker, "/debug:full", "/nodefaultlib", "/entry:entry",
        "/subsystem:console", "/out:sample.exe", "/pdb:sample.pdb", f"/pdbpagesize:{page}",
        "/pdbstream:/fixture-header=sample types.h",
        "main.o", "worker source.o")


def section(text, title):
    return text.split(title, 1)[1].split("\n\n\n", 1)[0]


def llvm_modules(dump):
    modules = []
    for index, name, obj, stream, count in re.findall(
            r"^\s*Mod (\d+) \| `(.*?)`: *\n\s*Obj: `(.*?)`: *\n"
            r"\s*debug stream: (\d+), # files: (\d+),", section(dump, "Modules "), re.M):
        modules.append(dict(index=int(index), name=name, object_file=obj,
                            stream=None if int(stream) == 65535 else int(stream), files=[]))
        modules[-1]["file_count"] = int(count)
    for line in section(dump, "Files ").splitlines():
        if match := re.match(r"\s*Mod (\d+) \|", line):
            module = modules[int(match[1])]
        elif match := re.match(r"\s*- \([^)]*\) (.*)", line):
            module["files"].append(match[1])
    for module in modules:
        assert len(module["files"]) == module.pop("file_count"), module
    return modules


def llvm_index(token):
    return int(token, 16) if token != "<no type>" else 0


def compare_types(actual, dump):
    expected = []
    by_index = {record["index"]: record for record in actual["records"]}
    types = section(dump, "Types (TPI Stream) ")
    headers = list(re.finditer(r"^ *(0x[0-9A-Fa-f]+) \| (LF_\w+) \[size = (\d+)\]"
                               r"(?: `([^`]+)`)?[^\n]*$", types, re.M))
    for ordinal, row in enumerate(headers):
        index, kind, size, name = row.groups()
        next_start = headers[ordinal + 1].start() if ordinal + 1 < len(headers) else len(types)
        details = types[row.end():next_start]
        index = int(index, 16)
        record = by_index[index]
        expected.append((index, kind, int(size)))
        if name:
            assert record["name"] == name, (record, name)
        if field_list := re.search(r"field list: (0x[0-9A-Fa-f]+|<no type>)", details):
            assert record["field_list"] == llvm_index(field_list[1]), (record, details)
        if size_of := re.search(r"sizeof (\d+)", details):
            assert record["size"] == int(size_of[1]), (record, details)
            assert record["forward_reference"] == ("forward ref" in details), (record, details)
        if kind == "LF_MODIFIER":
            modifier = re.search(r"referent = (0x[0-9A-Fa-f]+), modifiers = volatile", details)
            assert (record["modified_type"], record["modifiers"]) == (int(modifier[1], 16), 2)
        if kind == "LF_POINTER":
            pointer = re.search(r"referent = (0x[0-9A-Fa-f]+), mode = pointer, opts = None, kind = ptr64", details)
            assert (record["referent_type"], record["attributes"]) == (int(pointer[1], 16), 0x1000C)
        if kind == "LF_PROCEDURE":
            procedure = re.search(r"return type = (0x[0-9A-Fa-f]+).*# args = (\d+), param list = (0x[0-9A-Fa-f]+)",
                                  details)
            assert "calling conv = cdecl, options = None" in details
            assert (record["return_type"], record["argument_count"], record["argument_list"],
                    record["calling_convention"], record["options"]) == (
                        int(procedure[1], 16), int(procedure[2]), int(procedure[3], 16), 0, 0)
        if kind == "LF_ARGLIST":
            args = re.findall(r"^ *(0x[0-9A-Fa-f]+)(?: \([^\n]*?\))?:", details, re.M)
            assert record["argument_types"] == [int(arg, 16) for arg in args], (record, details)
        if kind == "LF_ARRAY":
            array = re.search(r"size: (\d+), index type: (0x[0-9A-Fa-f]+).*element type: (0x[0-9A-Fa-f]+)",
                              details)
            assert (record["size"], record["index_type"], record["element_type"]) == (
                int(array[1]), int(array[2], 16), int(array[3], 16)), (record, details)
        if kind == "LF_BITFIELD":
            bits = re.search(r"type = (0x[0-9A-Fa-f]+).*bit offset = (\d+), # bits = (\d+)", details)
            assert (record["type"], record["bit_offset"], record["bit_length"]) == (
                int(bits[1], 16), int(bits[2]), int(bits[3])), (record, details)
        if kind == "LF_FIELDLIST":
            children = []
            for field in re.finditer(
                    r"- LF_MEMBER \[name = `(.*?)`, Type = (0x[0-9A-Fa-f]+)(?: \([^\n]*?\))?, "
                    r"offset = (\d+), attrs = public\]"
                    r"|- LF_ENUMERATE \[(.*?) = (-?\d+)\]", details):
                member, ty, offset, enum_name, value = field.groups()
                if member is not None:
                    children.append(dict(kind="LF_MEMBER", attributes=3, name=member,
                                         type=int(ty, 16), offset=int(offset)))
                else:
                    children.append(dict(kind="LF_ENUMERATE", attributes=3, name=enum_name, value=int(value)))
            assert record["fields"] == children, (record, children)
            assert "unsupported_member_leaf" not in record
    assert [(row["index"], row["kind"], row["length"] + 2) for row in actual["records"]] == expected
    assert actual["index_begin"] == expected[0][0]
    assert actual["index_end"] == expected[-1][0] + 1
    assert actual["record_bytes"] == sum(row[2] for row in expected)
    assert {(r["kind"], r.get("name")) for r in actual["records"]} >= {
        ("LF_STRUCTURE", "Sample"), ("LF_ENUM", "Shade"), ("LF_UNION", "Pair"),
        ("LF_ARRAY", ""), ("LF_BITFIELD", None), ("LF_FIELDLIST", None),
    }


def compare(cwd, binary, oracle, machine, page):
    doc = json.loads(run(cwd, binary, "pdb", "sample.pdb"))
    dump = run(cwd, oracle, "dump", "--summary", "--streams", "--named-streams",
               "--modules", "--files", "--types", "sample.pdb")
    summary = section(dump, "Summary ")
    numbers = {name.strip(): int(value) for name, value in re.findall(r"^\s*([^:\n]+): (\d+)$", summary, re.M)}
    assert doc["format"] == "MSF 7.00"
    assert (doc["block_size"], doc["block_count"], len(doc["streams"])) == (
        numbers["Block Size"], numbers["Number of blocks"], numbers["Number of streams"])
    assert doc["block_size"] == page
    assert (doc["info"]["signature"], doc["info"]["age"], doc["info"]["guid"]) == (
        numbers["Signature"], numbers["Age"], re.search(r"GUID: \{([^}]+)\}", summary)[1].lower())
    assert doc["info"]["version"] == 20000404
    assert doc["dbi"]["version"] == 19990903 and doc["dbi"]["age"] == numbers["Age"]
    assert doc["dbi"]["machine"] == machine
    stream_rows = re.findall(r"^\s*Stream\s+(\d+)\s+\(\s*(\d+) bytes\)", section(dump, "Streams "), re.M)
    assert [(i, s) for i, s in enumerate(doc["streams"])] == [(int(i), int(s)) for i, s in stream_rows]
    named = re.findall(r"^\s*(/[^\n]+)\n\s*Index: (\d+)", section(dump, "Named Streams "), re.M)
    assert {r["name"]: r["stream"] for r in doc["info"]["named_streams"]} == {key: int(i) for key, i in named}
    assert "/fixture-header" in dict(named)
    expected_modules = llvm_modules(dump)
    assert doc["dbi"]["modules"] == expected_modules
    assert len(expected_modules) == 3
    assert {Path(path).name for module in expected_modules for path in module["files"]} == {
        "main.c", "worker source.c", "sample types.h",
    }
    assert doc["tpi"]["version"] == 20040203
    compare_types(doc["tpi"], dump)
    return doc


def u32(data, at):
    return struct.unpack_from("<I", data, at)[0]


def set_u32(data, at, value):
    struct.pack_into("<I", data, at, value)


def msf_layout(data):
    page = u32(data, 32)
    length = u32(data, 44)
    directory_map = u32(data, 52) * page
    directory = [u32(data, directory_map + i * 4) for i in range((length + page - 1) // page)]
    contents = b"".join(data[block * page:(block + 1) * page] for block in directory)[:length]
    count = u32(contents, 0)
    at = 4 + 4 * count
    tables = []
    for i in range(count):
        size = u32(contents, 4 + 4 * i)
        blocks = 0 if size == 0xFFFFFFFF else (size + page - 1) // page
        tables.append([at + 4 * j for j in range(blocks)])
        at += blocks * 4

    def physical(offset):
        return directory[offset // page] * page + offset % page

    return page, directory_map, physical, tables


def probe_files(cwd, binary, expected):
    data = (cwd / "sample.pdb").read_bytes()
    page, directory_map, physical, tables = msf_layout(data)

    def stream_start(stream):
        return u32(data, physical(tables[stream][0])) * page

    def reject(payload, message):
        (cwd / "invalid.pdb").write_bytes(payload)
        result = subprocess.run([binary, "pdb", "invalid.pdb"], cwd=cwd, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert result.returncode == 2 and result.stdout == "" and message in result.stderr, result

    reject(data[:43], "invalid or truncated")
    reject(data[:-1], "invalid or truncated")
    reject(b"not a pdb" + data[9:], "expected a Microsoft MSF 7.00 PDB")
    bad = bytearray(data)
    set_u32(bad, directory_map, len(data) // page)
    reject(bad, "invalid or truncated")
    bad = bytearray(data)
    set_u32(bad, physical(tables[2][0]), len(data) // page)
    reject(bad, "invalid or truncated")
    bad = bytearray(data)
    set_u32(bad, stream_start(3) + 36, 0xFFFFFFFF)
    reject(bad, "invalid or truncated")
    bad = bytearray(data)
    set_u32(bad, stream_start(2) + 12, 0xFFFFFFFF)
    reject(bad, "invalid or truncated")
    bad = bytearray(data)
    set_u32(bad, stream_start(2), 19961031)
    reject(bad, "unsupported PDB metadata variant")
    bad = bytearray(data)
    tpi = stream_start(2)
    first_record = tpi + u32(data, tpi + 4)
    struct.pack_into("<H", bad, first_record + 2, 0x1515)
    reject(bad, "unsupported PDB metadata variant")
    bad = bytearray(data)
    set_u32(bad, stream_start(1) + expected["streams"][1] - 4, 0x494E494D)
    reject(bad, "unsupported PDB metadata variant")
    bad = bytearray(data)
    info = stream_start(1)
    present = info + 32 + u32(data, info + 28) + 12
    assert u32(data, present) != 0
    set_u32(bad, present, 0)
    reject(bad, "invalid or truncated")
    bad = bytearray(data)
    bad[stream_start(3) + 128] = 0xFF
    reject(bad, "metadata names must use UTF-8")

    changed_data = bytearray(data)
    struct.pack_into("<H", changed_data, first_record + 2, 0x160B)
    first_list = first_record
    for record in expected["tpi"]["records"]:
        if record["kind"] == "LF_FIELDLIST":
            break
        first_list += record["length"] + 2
    struct.pack_into("<H", changed_data, first_list + 4, 0x1400)
    (cwd / "partial.pdb").write_bytes(changed_data)
    partial = json.loads(run(cwd, binary, "pdb", "partial.pdb"))["tpi"]["records"]
    assert len(partial) == len(expected["tpi"]["records"])
    assert partial[0] == dict(index=0x1000, leaf=0x160B, kind="unknown", length=6)
    first_field_list = next(record for record in partial if record["kind"] == "LF_FIELDLIST")
    assert first_field_list["fields"] == [] and first_field_list["unsupported_member_leaf"] == 0x1400

    assert len(tables[2]) >= 2
    different = bytearray(data)
    first, second = [physical(slot) for slot in tables[2][:2]]
    a, b = u32(data, first), u32(data, second)
    set_u32(different, first, b)
    set_u32(different, second, a)
    different[a * page:(a + 1) * page] = data[b * page:(b + 1) * page]
    different[b * page:(b + 1) * page] = data[a * page:(a + 1) * page]
    (cwd / "reordered.pdb").write_bytes(different)
    assert json.loads(run(cwd, binary, "pdb", "reordered.pdb")) == expected

    absent = bytearray(data)
    assert expected["streams"][0] == 0
    set_u32(absent, physical(4), 0xFFFFFFFF)
    (cwd / "absent.pdb").write_bytes(absent)
    changed = json.loads(run(cwd, binary, "pdb", "absent.pdb"))
    assert changed["streams"][0] is None
    changed["streams"][0] = 0
    assert changed == expected

    with (cwd / "oversized.pdb").open("wb") as file:
        file.truncate(64 * 1024 * 1024 + 1)
    for args in ((), ("oversized.pdb",), (".",)):
        result = subprocess.run([binary, "pdb", *args], cwd=cwd, text=True, capture_output=True)
        assert result.returncode == 2 and result.stdout == "" and result.stderr, result


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "build/exsanguinate").resolve()
    clang = tool("clang", "PDB_CLANG")
    linker = tool("lld-link", "PDB_LLD_LINK")
    oracle = tool("llvm-pdbutil", "PDB_LLVM_PDBUTIL")
    with tempfile.TemporaryDirectory(prefix="exsanguinate-pdb-") as tmp:
        for target, machine, page in (("x86_64", 0x8664, 4096), ("aarch64", 0xAA64, 8192)):
            cwd = Path(tmp) / f"{target}-{page}"
            cwd.mkdir()
            large = page == 4096
            fixture(cwd, clang, linker, target, page, large)
            doc = compare(cwd, binary, oracle, machine, page)
            if large:
                probe_files(cwd, binary, doc)
            modules = doc["dbi"]["modules"]
            print(f"{target} ({page}-byte blocks): {len(doc['streams'])} streams, {len(modules)} modules, "
                  f"{sum(len(m['files']) for m in modules)} source entries, "
                  f"{len(doc['tpi']['records'])} TPI records match LLVM")
    print("PDB corruption, partial types, absent stream, reordered blocks, and input limit checks passed")


if __name__ == "__main__":
    main()
