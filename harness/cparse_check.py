"""Compare parse-c projects with Clang layouts, XML, the type browser and optional Ghidra."""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from slot import slot

HERE = Path(__file__).resolve().parent
HEADER = HERE / "cparse_fixture.h"


def execute(binary, *args, status=0):
    result = subprocess.run([binary, *args], capture_output=True, timeout=60)
    assert result.returncode == status, (args, result.returncode, result.stderr[:500])
    if status:
        assert not result.stdout and result.stderr
    return result.stdout


def records(project):
    layouts = {item["name"]: (item["size"], item["alignment"]) for item in project["c_layouts"]}
    fields, values = {}, {}
    for item in project["data_types"]:
        name = item["name"]
        if item["kind"] != "type_def":
            assert layouts[name][0] == int(item["size"])
        for field in item.get("children", []):
            if field["kind"] == "enum_entry":
                values[name, field["name"]] = int(field["value"])
            elif "name" in field:
                fields[name, field["name"]] = int(field["offset"]), int(field["size"])
            else:
                assert (item["kind"] == "union" and field["size"] == item["size"]
                        and field["children"][0]["text"].startswith("ABI storage"))
    return layouts, fields, values


def compare_clang(abi, layouts, fields, values, header=HEADER):
    declarations = [f'#include "{header.name}"']
    for name, (size, alignment) in layouts.items():
        declarations += [f'_Static_assert(sizeof({name}) == {size}, "{name} size");',
                         f'_Static_assert(_Alignof({name}) == {alignment}, "{name} alignment");']
    for (owner, name), (offset, size) in fields.items():
        declarations += [
            f'_Static_assert(__builtin_offsetof({owner}, {name}) == {offset}, "{owner}.{name} offset");',
            f'_Static_assert(sizeof((({owner} *)0)->{name}) == {size}, "{owner}.{name} size");']
    for (_, key), value in values.items():
        declarations.append(f'_Static_assert({key} == {value}, "{key} value");')
    target = {"lp64": "x86_64-unknown-linux-gnu", "ilp32": "i386-unknown-linux-gnu",
              "apple": "arm64-apple-macos13"}[abi]
    subprocess.run(["clang", "-I", header.parent, "-target", target, "-ffreestanding", "-std=c11",
                    "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-x", "c", "-"],
                   input="\n".join(declarations).encode(), check=True, timeout=60)


def payload(page):
    encoded = re.search(rb"<div hidden id='payload'>([^<]*)</div>", page)
    assert encoded
    return json.loads(base64.b64decode(encoded[1], validate=True))


def compare_html(page, layouts, fields, values):
    data = payload(page)
    by_id = {item["id"]: item["name"] for item in data["types"]}
    actual = {item["name"]: (item["size"], item["alignment"])
              for item in data["types"] if item["name"] in layouts}
    assert actual == layouts
    assert {(by_id[row["parent"]], row["field"]["name"]):
            (row["field"]["offset"], row["field"]["length"]) for row in data["members"]} == fields
    assert {(by_id[row["parent"]], row["name"]): int(row["value"]) for row in data["details"]} == values


def compare_ghidra(directory, xml, layouts, fields, values):
    # Ghidra's program loader expects a memory map. Supply four fixture bytes
    # without altering the exported type records.
    memory = (b'<MEMORY_MAP><MEMORY_SECTION NAME=".data" START_ADDR="00001000" '
              b'LENGTH="0x4" PERMISSIONS="rw"><MEMORY_CONTENTS FILE_NAME="test.bytes" '
              b'FILE_OFFSET="0x0"/></MEMORY_SECTION></MEMORY_MAP>')
    (directory / "test.bytes").write_bytes(b"test")
    program = directory / "program.xml"
    program.write_bytes(xml.replace(b"</PROGRAM>", memory + b"</PROGRAM>"))
    paths = [node.get("NAMESPACE", "/").rstrip("/") + "/" + node.attrib["NAME"]
             for node in ET.fromstring(xml).findall("DATATYPES/*")]
    with slot("ghidra"):
        result = subprocess.run([
            "analyzeHeadless", directory, "CLayouts", "-import", program, "-noanalysis",
            "-max-cpu", "1", "-deleteProject", "-scriptPath", HERE / "cparse_ghidra",
            "-postScript", "CParseLayouts.java", *paths
        ], capture_output=True, text=True, timeout=180)
    log = result.stdout + result.stderr
    assert result.returncode == 0 and "REPORT: Import succeeded" in log, log[-2500:]
    sizes = {k: int(v) for k, v in re.findall(r"CP_LAYOUT (\w+) (\d+)", log)}
    got = {(owner, key): (int(o), int(s)) for owner, key, o, s in
           re.findall(r"CP_FIELD (\w+) (\w+) (\d+) (\d+)", log)}
    enums = {(owner, key): int(v) for owner, key, v in re.findall(r"CP_ENUM (\w+) (\w+) (-?\d+)", log)}
    assert sizes == {key: layout[0] for key, layout in layouts.items()}, (layouts, sizes, log[-1300:])
    assert got == fields, (got.items() ^ fields.items(), log[-1000:])
    assert enums == values, (enums, values)
    return {(owner, key): path for owner, key, path in re.findall(r"CP_BASE (\w+) (\w+) (/\S+)", log)}


def check(binary, abi, headless, directory):
    raw = execute(binary, "parse-c", HEADER, "--abi", abi)
    if abi == "lp64":
        assert raw == execute(binary, "parse-c", HEADER)
    project = json.loads(raw)
    assert project["abi"] == abi
    layouts, fields, values = records(project)
    assert len(layouts) == 8 and len(fields) == 23 and len(values) == 4
    compare_clang(abi, layouts, fields, values)
    path = directory / "types.json"
    path.write_bytes(raw)
    assert payload(execute(binary, "workbench", path)) == project
    compare_html(execute(binary, "parse-c", HEADER, "--abi", abi, "--html"), layouts, fields, values)
    xml = execute(binary, "export-xml", path)
    saved = directory / "types.xml"
    saved.write_bytes(xml)
    assert json.loads(execute(binary, "import-xml", saved))["data_types"] == project["data_types"]
    if headless:
        compare_ghidra(directory, xml, layouts, fields, values)
    print(f"{abi} passed Clang, workbench, type browser, XML" + (" and Ghidra" if headless else "")
          + f" with {len(layouts)} types, {len(fields)} members and {len(values)} enum values")


def check_collisions(binary, abi, headless, directory):
    # Each order starts a new parser. A previous declaration must not prime the cache.
    for reverse in (False, True):
        members = ["unsigned int a[2];", "uint b[2];"]
        if reverse:
            members.reverse()
        header = directory / "aliases.h"
        header.write_text(
            "typedef char uint; struct S { " + " ".join(members) + " }; typedef struct S S;\n"
            "typedef unsigned short ushort; typedef char ulonglong;\n"
            "typedef struct { unsigned int *native; uint *alias; uint **chain; "
            "unsigned short x[2][3]; ushort y[2][3]; ushort z[3][2]; "
            "unsigned long long wide; ulonglong narrow; } Refs;\n")
        raw = execute(binary, "parse-c", header, "--abi", abi)
        project = json.loads(raw)
        layouts, fields, values = records(project)
        assert layouts["S"] == (12, 4)
        assert fields["S", "a"] == (4 if reverse else 0, 8)
        assert fields["S", "b"] == (0 if reverse else 8, 2)
        compare_clang(abi, layouts, fields, values, header)
        page = execute(binary, "parse-c", header, "--abi", abi, "--html")
        compare_html(page, layouts, fields, values)
        catalog = payload(page)
        types = {row["id"]: row for row in catalog["types"]}
        labels = {row["name"] for row in types.values()}
        assert {"uint[2]", "unsigned int[2]", "ushort[2][3]", "ushort[3][2]"} <= labels
        assert len(labels) == len(types)
        for row in catalog["members"]:
            field = row["field"]
            assert types[field["type_id"]]["name"] == field["type"]
        path = directory / "aliases.json"
        path.write_bytes(raw)
        xml = execute(binary, "export-xml", path)
        saved = directory / "aliases.xml"
        saved.write_bytes(xml)
        assert json.loads(execute(binary, "import-xml", saved))["data_types"] == project["data_types"]
        if headless:
            got = compare_ghidra(directory, xml, layouts, fields, values)
            expected = {
                ("S", "a"): "/uint", ("S", "b"): "/C/uint",
                ("Refs", "native"): "/uint", ("Refs", "alias"): "/C/uint",
                ("Refs", "chain"): "/C/uint", ("Refs", "x"): "/ushort",
                ("Refs", "y"): "/C/ushort", ("Refs", "z"): "/C/ushort",
                ("Refs", "wide"): "/ulonglong", ("Refs", "narrow"): "/C/ulonglong",
            }
            assert got == expected, got.items() ^ expected.items()
    print(f"{abi} distinguished builtin and alias arrays, pointers and scalars in both orders")


def check_merge(binary, directory):
    # Preserve program data, unrelated attributes and prior declarations.
    first = directory / "first.h"
    first.write_text("typedef struct cell Cell; struct cell { Cell *next; int code; }; "
                     "typedef struct { Cell item; } Box;")
    project = json.loads(execute(binary, "parse-c", first))
    project.update(format="Mach-O 64", language="AARCH64:LE:64:v8A", processor="aarch64",
                   functions=[dict(name="example", address="0x1020", end="0x1040", blocks=[],
                                   references=[], **{"import": False})],
                   annotations={"counter": 2 ** 63 + 41, "comment": "retain me"})
    source = directory / "base.json"
    original = json.dumps(project)
    source.write_text(original)
    merged = json.loads(execute(binary, "parse-c", HEADER, "--project", source))
    assert source.read_text() == original
    for key, value in project.items():
        if key in ("data_types", "c_layouts"):
            assert merged[key][:len(value)] == value
        else:
            assert merged[key] == value, key
    additions = {key: merged[key][len(project[key]):] for key in ("data_types", "c_layouts")}
    compare_clang("apple", *records(additions))
    target = directory / "merged.json"
    target.write_text(json.dumps(merged))
    assert payload(execute(binary, "workbench", target)) == merged
    assert b'<STRUCTURE NAME="Record"' in execute(binary, "export-xml", target)
    execute(binary, "parse-c", HEADER, "--project", target, status=1)
    execute(binary, "parse-c", HEADER, "--abi", "ilp32", "--project", source, status=1)
    # A previous project may predate category isolation. Its /uint would
    # intercept the builtin behind the fixture's unsigned matrix[2][3].
    legacy = dict(kind="type_def", name="uint", namespace="/", datatype="char", datatype_namespace="/")
    project["data_types"].append(legacy)
    source.write_text(json.dumps(project))
    execute(binary, "parse-c", HEADER, "--project", source, status=1)
    legacy["namespace"] = "/C"
    source.write_text(json.dumps(project))
    execute(binary, "parse-c", HEADER, "--project", source)
    project.update(processor="x86", format="PE", language="x86:LE:64:default:windows")
    source.write_text(json.dumps(project))
    execute(binary, "parse-c", HEADER, "--project", source, status=1)
    print("AArch64 LP64 Clang and project merge passed, conflicts and ABI mismatches refused")


def check_bulk(binary, directory):
    header = directory / "bulk.h"
    header.write_text("".join(
        f"typedef struct {{ char a; long b; unsigned short c[{i % 5 + 1}]; }} Row{i};\n"
        for i in range(1000)))
    data = execute(binary, "parse-c", header)
    layouts, fields, values = records(json.loads(data))
    assert len(layouts) == 1000 and len(fields) == 3000
    compare_clang("lp64", layouts, fields, values, header)
    print(f"Clang verified 1,000 generated types with 3,000 fields, {len(data)} project bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--bulk", action="store_true", help="verify 1,000 generated structures")
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(dir=HERE.parent / "build") as tmp:
        directory = Path(tmp)
        for abi in ("lp64", "ilp32"):
            check(binary, abi, args.headless, directory)
            check_collisions(binary, abi, args.headless, directory)
        check_merge(binary, directory)
        if args.bulk:
            check_bulk(binary, directory)
        invalid = directory / "invalid.h"
        for suffix in [
            "struct T { unsigned value:2; };", "struct T { int value, value; };",
            "struct T { Unknown x; };", "struct Loop { struct Loop next; };",
            "struct T { int *a[0]; };", "struct T { int a[2147483647]; };",
            "struct T { int a[]; };", "struct T { void (*callback)(void); };",
            "#pragma pack(1)", "/* unclosed", "enum E { A = 2147483647, B };",
            "typedef int I; typedef short I;",
        ]:
            invalid.write_text("typedef int Good;\n" + suffix)
            execute(binary, "parse-c", invalid, status=1)
        execute(binary, "parse-c", HEADER, "--abi", "other", status=2)
        print("Invalid and unsupported declarations refused without partial output")


if __name__ == "__main__":
    main()
