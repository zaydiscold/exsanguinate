"""Compile nested C11 layouts and check parse-c's project, browser and PROGRAM XML."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from cparse_check import execute, payload
from slot import slot

TARGETS = {"lp64": "x86_64-unknown-linux-gnu", "ilp32": "i386-unknown-linux-gnu"}
FIXTURE = """\
typedef unsigned short Half;
struct Outer {
    char prefix;
    union { /* Outer.anon1 */
        struct { /* Outer.anon1.anon1 */
            int count;
            Half flag;
        };
        unsigned long raw;
    };
    union { /* Outer.anon2 */
        char data[9];
        int number;
    } blocks[2], *block;
    struct { short value; } left, right; /* Outer.anon3 */
    char tail;
};
typedef struct { /* Alias */
    struct { /* Alias.anon1 */
        char small;
        union { long long wide; int narrow; }; /* Alias.anon1.anon1 */
    };
    struct { char small; } named; /* Alias.anon2 */
} Alias;
#pragma pack(push, 1)
typedef union { /* Packed */
    struct { char prefix; double measure; }; /* Packed.anon1 */
    char bytes[9];
} Packed;
#pragma pack(pop)
struct Link {
    union { /* Link.anon1 */
        struct Link *next;
    } links[2];
    char tail;
};
"""
ROOT_TYPES = {"Outer": "struct Outer", "Alias": "Alias", "Packed": "Packed", "Link": "struct Link"}
GHDRA_SCRIPT = """\
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.Pointer;

public class CParseAnonymousReadback extends GhidraScript {
    public void run() throws Exception {
        var manager = currentProgram.getDataTypeManager();
        for (String path : getScriptArgs()) {
            if (!(manager.getDataType(path) instanceof Composite record)) {
                throw new IllegalStateException("Missing composite " + path);
            }
            println("CP_ANON_TYPE " + path + " " + record.getLength());
            for (var field : record.getDefinedComponents()) {
                if (field.getComment() != null && field.getComment().startsWith("ABI storage")) continue;
                var base = field.getDataType();
                while (base instanceof Array || base instanceof Pointer) {
                    base = base instanceof Array a ? a.getDataType() : ((Pointer) base).getDataType();
                }
                String name = field.getFieldName();
                println("CP_ANON_MEMBER " + path + " " + (name == null ? "-" : name) + " " +
                    field.getOffset() + " " + field.getLength() + " " + base.getPathName());
            }
        }
    }
}
"""


def source_members(record):
    for member in record["children"]:
        if not any(child.get("text", "").startswith("ABI storage") for child in member.get("children", [])):
            yield member


def clang_layouts(command, header, directory):
    dump = subprocess.check_output([*command, "-Xclang", "-fdump-record-layouts-complete",
                                    "-c", "-x", "c", header, "-o", directory / "header.o"],
                                   text=True, timeout=60)
    markers = {i: marker[1] for i, line in enumerate(FIXTURE.splitlines(), 1)
               if (marker := re.search(r"/\* (\S+) \*/", line))}
    layouts = {}
    for block in dump.split("*** Dumping AST Record Layout\n")[1:]:
        title, *rows, extent = block.strip().splitlines()
        kind, label = title.split(" | ", 1)[1].split(" ", 1)
        location = re.search(r"\(unnamed(?: struct| union)? at .*:(\d+):\d+\)$", label)
        name = markers[int(location[1])] if location else label
        if not location and name not in ROOT_TYPES:
            continue
        size, align = map(int, re.search(r"\[sizeof=(\d+), align=(\d+)\]", extent).groups())
        offsets = []
        for row in rows:
            direct = re.fullmatch(r"\s*(\d+) \| {3}(\S.*)", row)
            if direct:
                spelling = direct[2].rstrip()
                field = None if spelling.endswith(")") else spelling.rsplit(" ", 1)[1]
                offsets.append((field, int(direct[1])))
        assert name not in layouts, name
        layouts[name] = (kind, size, align, offsets)
    return layouts


def member_checks(records, owner, c_type, start=0):
    for member in source_members(records[owner]):
        offset = start + int(member["offset"])
        if "name" not in member:
            yield from member_checks(records, member["datatype"], c_type, offset)
            continue
        field = member["name"]
        yield f'_Static_assert(__builtin_offsetof({c_type}, {field}) == {offset}, "{field} offset");'
        yield f'_Static_assert(sizeof((({c_type} *)0)->{field}) == {member["size"]}, "{field} size");'


def compare_clang(abi, header, directory, layouts, records):
    command = ["clang", "-target", TARGETS[abi], "-std=c11", "-pedantic-errors", "-Wall", "-Wextra", "-Werror"]
    actual = {name: ("struct" if record["kind"] == "structure" else "union", *layouts[name],
                     [(row.get("name"), int(row["offset"])) for row in source_members(record)])
              for name, record in records.items()}
    assert clang_layouts(command, header, directory) == actual, actual
    lines = [f'#include "{header.name}"']
    for owner, c_type in ROOT_TYPES.items():
        size, alignment = layouts[owner]
        lines.extend([f'_Static_assert(sizeof({c_type}) == {size}, "{owner} size");',
                      f'_Static_assert(_Alignof({c_type}) == {alignment}, "{owner} alignment");'])
        lines.extend(member_checks(records, owner, c_type))
    lines.extend(member_checks(records, "Outer.anon2", "__typeof__(((struct Outer *)0)->blocks[0])"))
    translation = directory / "layout.c"
    translation.write_text("\n".join(lines) + "\n")
    subprocess.run([*command, "-c", translation, "-o", directory / "layout.o"], check=True, timeout=60)


def compare_browser(binary, header, abi, records):
    browser = payload(execute(binary, "parse-c", header, "--abi", abi, "--html"))
    types = {row["id"]: row for row in browser["types"]}
    actual = {name: [] for name in records}
    for row in browser["members"]:
        member = row["field"]
        target = types[member["type_id"]]
        assert member["type"] == target["name"]
        name = member["name"] or None
        if name is None:
            assert member["comment"] == "Anonymous C member"
            assert target["category"] == "/C/Anonymous"
        actual[types[row["parent"]]["name"]].append((name, member["offset"], member["length"]))
    assert actual == {
        owner: [(row.get("name"), int(row["offset"]), int(row["size"])) for row in source_members(record)]
        for owner, record in records.items()}


def compare_ghidra(directory, xml, records):
    program = directory / "program.xml"
    (directory / "test.bytes").write_bytes(b"test")
    memory = (b'<MEMORY_MAP><MEMORY_SECTION NAME=".data" START_ADDR="00001000" '
              b'LENGTH="0x4" PERMISSIONS="rw"><MEMORY_CONTENTS FILE_NAME="test.bytes" '
              b'FILE_OFFSET="0x0"/></MEMORY_SECTION></MEMORY_MAP>')
    program.write_bytes(xml.replace(b"</PROGRAM>", memory + b"</PROGRAM>"))
    (directory / "CParseAnonymousReadback.java").write_text(GHDRA_SCRIPT)
    paths = {record["namespace"].rstrip("/") + "/" + name: record for name, record in records.items()}
    with slot("ghidra"):
        result = subprocess.run(["analyzeHeadless", directory, "AnonymousC", "-import", program,
                                 "-noanalysis", "-max-cpu", "1", "-deleteProject", "-scriptPath", directory,
                                 "-log", directory / "ghidra.log", "-scriptlog", directory / "script.log",
                                 "-postScript", "CParseAnonymousReadback.java", *paths],
                                text=True, capture_output=True, timeout=180)
    log = result.stdout + result.stderr
    assert result.returncode == 0 and "REPORT: Import succeeded" in log, log[-4500:]
    sizes = dict(re.findall(r"CP_ANON_TYPE (\S+) (\d+)", log))
    assert sizes == {path: record["size"] for path, record in paths.items()}, log[-4500:]
    actual = {path: [] for path in paths}
    for path, name, offset, size, base in re.findall(r"CP_ANON_MEMBER (\S+) (\S+) (\d+) (\d+) (\S+)", log):
        actual[path].append((name, int(offset), size, base if base.startswith("/C/Anonymous/") or name == "next" else None))
    for path, record in paths.items():
        expected = []
        for row in source_members(record):
            namespace = row["datatype_namespace"]
            base = re.split(r"[\s\[]", row["datatype"], maxsplit=1)[0]
            name = row.get("name", "-")
            check_base = namespace == "/C/Anonymous" or name == "next"
            expected.append((name, int(row["offset"]), row["size"], f"{namespace.rstrip('/')}/{base}" if check_base else None))
        observed = actual[path]
        if record["kind"] == "union":
            # The XML reader appends initially unresolved members on a later pass.
            observed = sorted(observed, key=lambda member: member[:3])
            expected.sort(key=lambda member: member[:3])
        assert observed == expected, (path, observed, expected, log[-4500:])


def check(binary, header, directory, abi, headless):
    raw = execute(binary, "parse-c", header, "--abi", abi)
    project = json.loads(raw)
    layouts = {row["name"]: (row["size"], row["alignment"]) for row in project["c_layouts"]}
    records = {row["name"]: row for row in project["data_types"] if row["kind"] in ("structure", "union")}
    for name, record in records.items():
        assert int(record["size"]) == layouts[name][0]
        assert record["namespace"] == ("/C/Anonymous" if "." in name else "/")
    assert len(records) == 13
    compare_clang(abi, header, directory, layouts, records)
    compare_browser(binary, header, abi, records)
    path = directory / "nested.json"
    path.write_bytes(raw)
    assert payload(execute(binary, "workbench", path)) == project
    xml = execute(binary, "export-xml", path)
    xml_path = directory / "nested.xml"
    xml_path.write_bytes(xml)
    assert json.loads(execute(binary, "import-xml", xml_path))["data_types"] == project["data_types"]
    assert len(ET.fromstring(xml).findall("DATATYPES/*/MEMBER[@DATATYPE_NAMESPACE='/C/Anonymous']")) == 11
    if headless:
        compare_ghidra(directory, xml, records)
    other = directory / "other.h"
    other.write_text("typedef struct { union { short low; int full; }; } Second;\n")
    other_raw = execute(binary, "parse-c", other, "--abi", abi)
    other_project = json.loads(other_raw)
    other_path = directory / "other.json"
    other_path.write_bytes(other_raw)
    for target, source, previous, added in ((path, other, project, other_project),
                                             (other_path, header, other_project, project)):
        original = target.read_bytes()
        combined = json.loads(execute(binary, "parse-c", source, "--project", target, "--abi", abi))
        for key in ("data_types", "c_layouts"):
            assert combined[key] == previous[key] + added[key]
        assert target.read_bytes() == original
    execute(binary, "parse-c", header, "--project", path, "--abi", abi, status=1, diagnostic=b"DuplicateName")
    print(f"{abi}: {len(records)} compiled record layouts, promoted members, browser, XML and project merges"
          + (", including Ghidra component readback" if headless else ""))


def check_rejections(binary, directory):
    path = directory / "invalid.h"
    for text, diagnostic in [
        ("int x; union { struct { int x; }; };", b"DuplicateName"),
        ("struct { int x; }; int x;", b"DuplicateName"),
        ("union { int x; }; struct { int x; };", b"DuplicateName"),
        ("struct { int x; } named,;", b"Syntax"),
        ("struct Named { int x; };", b"UnsupportedDeclaration"),
        ("int;", b"Syntax"),
        ("unsigned x:2;", b"UnsupportedToken"),
        ("struct { " * 33 + "int x;" + " };" * 33, b"TooLarge"),
    ]:
        path.write_text(f"typedef int Good; struct Invalid {{ {text} }};\n")
        execute(binary, "parse-c", path, status=1, diagnostic=diagnostic)
    for declarator in ("Names[2]", "*Names"):
        path.write_text(f"typedef struct {{ struct {{ int x; }}; }} {declarator};\n")
        execute(binary, "parse-c", path, status=1, diagnostic=b"UnsupportedDeclaration")
    print("Conflicting promotions, invalid declarators, unsupported layouts and excessive nesting refused")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--headless", action="store_true", help="Read back XML in local Ghidra")
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="cparse-layout-") as temp:
        directory = Path(temp)
        header = directory / "nested.h"
        header.write_text(FIXTURE)
        for abi in TARGETS:
            check(binary, header, directory, abi, args.headless)
        check_rejections(binary, directory)


if __name__ == "__main__":
    main()
