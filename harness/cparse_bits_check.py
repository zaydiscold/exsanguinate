"""Compare Exsanguinate C bitfield layouts and project views against x86 Clang."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from cparse_check import execute, payload


TARGETS = {"lp64": "x86_64-unknown-linux-gnu", "ilp32": "i386-unknown-linux-gnu"}
FIXTURE = """\
enum Width { BITS = 3 };
typedef unsigned short Half;
typedef unsigned long long Wide;

struct Header {
    unsigned low:3, :2, high:6;
    signed char sign:4;
    _Bool accepted:1;
    enum Width code:BITS;
    Half count:010;
    unsigned hex:0x4;
    unsigned int :0;
    char end;
};
struct Boundaries { char pre; unsigned payload:24; unsigned cross:9; char end; };
struct Unnamed { char pre; unsigned :32; char end; };
struct Zero { unsigned :0; char pre; unsigned :0, :0; char end; unsigned long :0; };
struct WideBits { char pre; Wide first:33, second:32; char end; };
struct NarrowRun { unsigned char a:5, b:6; unsigned short c:12, d:9; char end; };
struct LongBits { unsigned long first:17, second:20; char end; };
struct Nested {
    char marker;
    union { /* Nested.anon1 */
        struct { /* Nested.anon1.anon1 */
            unsigned enabled:1, :2, code:3;
        };
        unsigned char raw;
    };
    char end;
};
union Choices { unsigned word:1; signed char small:7; Wide :33; unsigned :0; };
union Tiny { Wide narrow:3; };
union UnnamedOnly { unsigned :9; };
#pragma pack(push, wire, 1)
struct PackedWide {
    signed char initial:1;
    unsigned long long full:64;
    unsigned :0;
    char end;
};
#pragma pack(pop, wire)
"""


def fixture():
    parts = [FIXTURE]
    for pack in (0, 1, 2, 4, 8, 16):
        parts.append(f"#pragma pack(push, {pack})")
        for group, (base, width) in enumerate(
            [("_Bool", 1), ("unsigned char", 8), ("unsigned short", 16),
             ("unsigned int", 32), ("unsigned long long", 64)]
        ):
            for first in (1, 7, 15, 31):
                suffix = f"{pack}_{group}_{first}"
                parts.append(
                    f"struct Run{suffix} {{ unsigned pre:{first}; {base} a:{width}, "
                    f":{width // 2 or 1}, b:{width}; unsigned short :0; char end; }};"
                )
                parts.append(f"union Overlay{suffix} {{ {base} a:{width}, :{width}; char end; }};")
            parts.append(f"union Pad{pack}_{group} {{ {base} :{width}, a:1; }};")
        parts.append("#pragma pack(pop)")
    return "\n".join(parts) + "\n"


def clang_layouts(command, path, source):
    dump = subprocess.check_output(
        [*command, "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only", "-x", "c", path],
        text=True, timeout=60,
    )
    markers = {i: match[1] for i, line in enumerate(source.splitlines(), 1)
               if (match := re.search(r"/\* (\S+) \*/", line))}
    layouts = {}
    for block in dump.split("*** Dumping AST Record Layout\n")[1:]:
        title, *rows, extent = block.strip().splitlines()
        kind, label = title.split(" | ", 1)[1].split(" ", 1)
        if label.startswith("__"):
            continue
        location = re.search(r"\((?:unnamed|anonymous)(?: struct| union)? at .*:(\d+):\d+\)$", label)
        name = markers[int(location[1])] if location else label
        size, alignment = map(int, re.search(r"\[sizeof=(\d+), align=(\d+)\]", extent).groups())
        fields = []
        for row in rows:
            direct = re.fullmatch(r"\s*(\d+)(?::(?:(\d+)-(\d+)|(-)))? \| {3}(\S.*)", row)
            if direct is None:
                continue
            offset, low, high, zero, spelling = direct.groups()
            field_name = "" if spelling.endswith((" ", ")")) else spelling.rsplit(" ", 1)[-1]
            bit_offset, bit_size = (0, 0) if zero else (None, None)
            if low is not None:
                bit_offset = int(low)
                bit_size = int(high) - bit_offset + 1
            fields.append((field_name, int(offset), bit_offset, bit_size))
        assert name not in layouts, name
        layouts[name] = (kind, size, alignment, fields)
    return layouts


def compare_project(command, path, project, expected):
    layouts = {record["name"]: record for record in project["c_layouts"]}
    records = {record["name"]: record for record in project["data_types"]
               if record["kind"] in ("structure", "union")}
    assert records.keys() == expected.keys(), (records.keys() - expected.keys(), expected.keys() - records.keys())
    assert layouts["Wide"]["size"] == 8 and layouts["Half"]["size"] == 2
    asserts = [f'#include "{path.name}"']
    bits = 0
    for name, (kind, size, align, positions) in expected.items():
        record = records[name]
        assert (int(record["size"]), layouts[name]["alignment"], layouts[name]["size"]) == (size, align, size), name
        assert record["kind"] == ("structure" if kind == "struct" else "union"), name
        fields = [field for field in record["children"]
                  if not any(child["text"].startswith("ABI storage")
                             for child in field.get("children", []))]
        actual = [(field.get("name", ""), int(field["offset"]),
                   field.get("bit_offset"), field.get("bit_size")) for field in fields]
        assert actual == positions, (name, actual, positions)
        for field, (field_name, offset, bit_offset, bit_size) in zip(fields, positions, strict=True):
            if bit_size is not None:
                assert field["kind"] == "bit_field", (name, field)
                assert int(field["size"]) == (bit_offset + bit_size + 7) // 8, (name, field)
                bits += 1
            else:
                assert field["kind"] == "member", (name, field)
                if not field_name:
                    assert int(field["size"]) == expected[field["datatype"]][1], (name, field)
                elif "." not in name:
                    target = f"(({kind} {name} *)0)->{field_name}"
                    asserts.append(f'_Static_assert(sizeof({target}) == {field["size"]}, "{name}.{field_name} size");')
    for type_name, field_name, base in [
        ("Header", "count", "Half"), ("Header", "code", "Width"),
        ("Header", "accepted", "bool"), ("Header", "sign", "sbyte"), ("WideBits", "first", "Wide"),
    ]:
        member = next(field for field in records[type_name]["children"] if field.get("name") == field_name)
        assert member["datatype"] == base, member
    subprocess.run([*command, "-I", path.parent, "-fsyntax-only", "-x", "c", "-"],
                   input="\n".join(asserts), text=True, check=True, timeout=60)
    return bits


def compare_browser(page, project):
    catalog = payload(page)
    types = {row["id"]: row for row in catalog["types"]}
    browser = {(types[row["parent"]]["name"], row["field"]["ordinal"]): row["field"]
               for row in catalog["members"] if "bit_size" in row["field"]}
    project_bits = {(kind["name"], ordinal): row for kind in project["data_types"]
                    for ordinal, row in enumerate(kind.get("children", []))
                    if row["kind"] == "bit_field"}
    assert browser.keys() == project_bits.keys()
    for key, row in project_bits.items():
        field = browser[key]
        assert (field["offset"], field["length"], field["name"]) == (
            int(row["offset"]), int(row["size"]), row.get("name", "")), (key, field)
        assert (field["bit_offset"], field["bit_size"]) == (row["bit_offset"], row["bit_size"]), (key, field)
        assert field["type"] == types[field["type_id"]]["name"], field


def check(binary, clang, abi, directory, source):
    path = directory / "bitfields.h"
    path.write_text(source)
    args = ("parse-c", path, "--abi", abi)
    raw = execute(binary, *args)
    project = json.loads(raw)
    project_path = directory / f"bitfields-{abi}.json"
    project_path.write_bytes(raw)
    command = (clang, "-target", TARGETS[abi], "-std=c11", "-ffreestanding")
    expected = clang_layouts(command, path, source)
    bits = compare_project(command, path, project, expected)
    compare_browser(execute(binary, *args, "--html"), project)
    assert payload(execute(binary, "workbench", project_path))["data_types"] == project["data_types"]
    execute(binary, "export-xml", project_path, status=1)

    ordinary = directory / "regular.h"
    ordinary.write_text("struct Ordinary { int value; };\n")
    ordinary_project = directory / "regular.json"
    baseline = execute(binary, "parse-c", ordinary, "--abi", abi)
    ordinary_project.write_bytes(baseline)
    assert b"<STRUCTURE" in execute(binary, "export-xml", ordinary_project)
    for target, added in ((ordinary_project, path), (project_path, ordinary)):
        original = target.read_bytes()
        merged = execute(binary, "parse-c", added, "--abi", abi, "--project", target)
        merged_path = directory / f"merged-{abi}.json"
        merged_path.write_bytes(merged)
        snapshot = json.loads(merged)
        first, second = (baseline, raw) if added == path else (raw, baseline)
        assert snapshot["data_types"] == json.loads(first)["data_types"] + json.loads(second)["data_types"]
        assert target.read_bytes() == original
        execute(binary, "export-xml", merged_path, status=1)
    if abi == "lp64":
        foreign = directory / "aarch64.json"
        foreign.write_text(json.dumps({**json.loads(baseline), "processor": "aarch64",
                                       "language": "AARCH64:LE:64:v8A", "format": "ELF64"}))
        execute(binary, *args, "--project", foreign, status=1, diagnostic=b"IncompatibleAbi")
    print(f"{abi}: {len(expected)} Clang record layouts, {bits} bitfields, browser and workbench data, "
          "merge and XML refusal")


def check_rejections(binary, directory):
    path = directory / "invalid.h"
    cases = [
        ("struct Bad { unsigned a:0; };", b"InvalidBitField"),
        ("struct Bad { unsigned a:33; };", b"InvalidBitField"),
        ("struct Bad { unsigned a:-1; };", b"InvalidBitField"),
        ("struct Bad { _Bool a:2; };", b"InvalidBitField"),
        ("struct Bad { float a:4; };", b"InvalidBitField"),
        ("struct Bad { int *a:4; };", b"InvalidBitField"),
        ("struct Bad { int a[3]:4; };", b"InvalidBitField"),
        ("struct Bad { struct { int value; } a:4; };", b"InvalidBitField"),
        ("typedef int *Pointer; struct Bad { Pointer a:1; };", b"InvalidBitField"),
        ("struct Bad { unsigned a:; };", b"InvalidNumber"),
        ("struct Bad { unsigned a:1 + 2; };", b"Syntax"),
        ("struct Bad { unsigned :0; };", b"IncompleteType"),
        ("struct Bad { char pad[2147483647]; unsigned a:1; };", b"TooLarge"),
        ("union Bad { unsigned :0; };", b"IncompleteType"),
        ("struct Bad { unsigned a:1, a:2; };", b"DuplicateName"),
        ("struct Bad { struct { unsigned a:2; }; int a; };", b"DuplicateName"),
        ("struct Bad { unsigned a:1; union { unsigned a:2; }; };", b"DuplicateName"),
    ]
    for suffix, diagnostic in cases:
        path.write_text("typedef int Good;\n" + suffix)
        for mode in ((), ("--html",)):
            execute(binary, "parse-c", path, *mode, status=1, diagnostic=diagnostic)
    path.write_text("struct NativeWidth { unsigned long wide:33; };")
    execute(binary, "parse-c", path, "--abi", "lp64")
    execute(binary, "parse-c", path, "--abi", "ilp32", status=1, diagnostic=b"InvalidBitField")
    print(f"{len(cases)} invalid or unsupported declarations refused for JSON and HTML, plus ILP32 long overflow")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--clang", default="clang")
    args = parser.parse_args()
    binary = args.binary.resolve()
    source = fixture()
    with tempfile.TemporaryDirectory(prefix="cparse-bitfields-") as temp:
        for abi in TARGETS:
            check(binary, args.clang, abi, Path(temp), source)
        check_rejections(binary, Path(temp))


if __name__ == "__main__":
    main()
