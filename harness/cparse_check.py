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


def execute(binary, *args, status=0, diagnostic=None):
    result = subprocess.run([binary, *args], capture_output=True, timeout=60)
    assert result.returncode == status, (args, result.returncode, result.stderr[:500])
    if status:
        assert not result.stdout and result.stderr
    if diagnostic:
        assert diagnostic in result.stderr, result.stderr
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


def ghidra_read(directory, xml, script, paths):
    # Ghidra's program loader expects a memory map. Supply four fixture bytes
    # without altering the exported type records.
    memory = (b'<MEMORY_MAP><MEMORY_SECTION NAME=".data" START_ADDR="00001000" '
              b'LENGTH="0x4" PERMISSIONS="rw"><MEMORY_CONTENTS FILE_NAME="test.bytes" '
              b'FILE_OFFSET="0x0"/></MEMORY_SECTION></MEMORY_MAP>')
    (directory / "test.bytes").write_bytes(b"test")
    program = directory / "program.xml"
    program.write_bytes(xml.replace(b"</PROGRAM>", memory + b"</PROGRAM>"))
    with slot("ghidra"):
        result = subprocess.run([
            "analyzeHeadless", directory, "CLayouts", "-import", program, "-noanalysis",
            "-max-cpu", "1", "-deleteProject", "-scriptPath", HERE / "cparse_ghidra",
            "-postScript", script, *paths
        ], capture_output=True, text=True, timeout=180)
    log = result.stdout + result.stderr
    assert result.returncode == 0 and "REPORT: Import succeeded" in log, log[-2500:]
    return log


def compare_ghidra(directory, xml, layouts, fields, values, properties=None):
    paths = [node.get("NAMESPACE", "/").rstrip("/") + "/" + node.attrib["NAME"]
             for node in ET.fromstring(xml).findall("DATATYPES/*")]
    log = ghidra_read(directory, xml, "CParseLayouts.java", paths)
    if properties is not None:
        properties.update({name: (int(alignment), enabled == "true") for name, alignment, enabled in
                           re.findall(r"CP_ALIGNMENT (\w+) (\d+) (true|false)", log)})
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


def packing_matrix(binary, directory, abi, base):
    # Cross all member-alignment caps on the array element and its containing
    # structure. Numbered labels also exercise pops through nested saves.
    header = directory / "matrix.h"
    cases = []
    limits = (0, 1, 2, 4, 8, 16)
    for i in limits:
        cases += [f"#pragma pack(push, outer, {i})",
                  f"typedef struct {{ char a; long b; double c; void *d; char e; }} Row{i};"]
        for j in limits:
            cases += [f"#pragma pack(push, inner_{j})", f"#pragma pack({j})",
                      f"typedef struct {{ char a; Row{i} b[2]; long long c; char d; }} Pair{i}_{j};",
                      "#pragma pack(push, 1)", f"#pragma pack(pop, inner_{j})"]
        cases += [f"typedef struct {{ char a; double b; char c; }} After{i};", "#pragma pack(pop, outer)"]
    header.write_bytes(("\r\n".join(cases) + "\r\n").encode())
    generated = json.loads(execute(binary, "parse-c", header, "--abi", abi))
    layouts, fields, values = records(generated)
    assert len(layouts) == 48 and len(fields) == 192
    compare_clang(abi, layouts, fields, values, header)
    combined = json.loads(execute(binary, "parse-c", header, "--abi", abi, "--project", base))
    original = json.loads(base.read_bytes())
    for key in ("c_layouts", "data_types"):
        assert combined[key] == original[key] + generated[key]
    return combined


def check_packing(binary, abi, headless, directory):
    header = HERE / "cparse_packing.h"
    raw = execute(binary, "parse-c", header, "--abi", abi)
    project = json.loads(raw)
    layouts, fields, values = records(project)
    assert len(layouts) == 16 and len(fields) == 50
    caps = {row["name"]: row["pack"] for row in project["c_layouts"] if "pack" in row}
    assert caps == {"Deferred": 2, "Two": 2, "ContainsPlain": 2, "OddTwo": 2, "ContainsUnion": 2,
                    "One": 1, "OddOne": 1, "Four": 4, "BackToOne": 1, "BackToTwo": 2,
                    "Eight": 8, "Sixteen": 16}
    assert layouts["Plain"] == layouts["Reset"] == layouts["Restored"] == layouts["Sixteen"]
    assert layouts["OddTwo"] == (10, 2) and layouts["OddOne"] == (9, 1)
    assert fields["ContainsPlain", "row"] == (2, layouts["Plain"][0])
    assert fields["Combined", "rows"] == (1, 2 * layouts["One"][0])
    assert fields["BackToOne", "value"] == (1, 8) and fields["BackToTwo", "value"] == (2, 8)
    compare_clang(abi, layouts, fields, values, header)
    if abi == "lp64":
        compare_clang("apple", layouts, fields, values, header)
    page = execute(binary, "parse-c", header, "--abi", abi, "--html")
    compare_html(page, layouts, fields, values)
    assert {t["name"]: t["comment"] for t in payload(page)["types"] if t["comment"]} == {
        name: f"#pragma pack({cap})" for name, cap in caps.items()}
    path = directory / "packed.json"
    path.write_bytes(raw)
    assert payload(execute(binary, "workbench", path)) == project
    execute(binary, "parse-c", header, "--abi", abi, "--project", path, status=1)
    other = "lp64" if abi == "ilp32" else "ilp32"
    execute(binary, "parse-c", header, "--abi", other, "--project", path, status=1)
    target = directory / "target.json"
    incompatible = ("ELF32", "ELF 32", "Mach-O 32") if abi == "lp64" else ("ELF64", "ELF 64", "Mach-O 64")
    conflicts = [{"format": fmt} for fmt in (*incompatible, "Portable Executable (PE)", "PE")]
    conflicts += [{"endian": "big"}, {"language": ""}, {"language": "x86:LE:64:default:windows"}]
    for changes in conflicts:
        target.write_text(json.dumps(dict(project, **changes)))
        execute(binary, "parse-c", header, "--abi", abi, "--project", target,
                status=1, diagnostic=b"IncompatibleAbi")
    combined = packing_matrix(binary, directory, abi, path)
    layouts, fields, values = records(combined)
    path.write_text(json.dumps(combined))
    xml = execute(binary, "export-xml", path)
    saved = directory / "packed.xml"
    saved.write_bytes(xml)
    assert json.loads(execute(binary, "import-xml", saved))["data_types"] == combined["data_types"]
    comparison = ""
    if headless:
        properties = {}
        compare_ghidra(directory, xml, layouts, fields, values, properties)
        assert properties.keys() == layouts.keys()
        # PROGRAM XML exports fixed offsets. Ghidra can retain the byte layout
        # while treating the imported components as manually placed.
        for name, (alignment, enabled) in properties.items():
            if not enabled and alignment == 1:
                continue
            assert alignment == layouts[name][1], (name, alignment, layouts[name])
        matches = sum(alignment == layouts[name][1] for name, (alignment, _) in properties.items())
        enabled = sum(packing for _, packing in properties.values())
        comparison = f", Ghidra XML retained all sizes and offsets ({matches} alignments match, {enabled} packed)"
    print(f"{abi} Clang verified {len(layouts)} packing layouts and {len(fields)} fields{comparison}")


def check_prototypes(binary, abi, headless, directory):
    header = HERE / "cparse_prototypes.h"
    raw = execute(binary, "parse-c", header, "--abi", abi, diagnostic=b"no variadic flag")
    project = json.loads(raw)
    functions = project["c_prototypes"]
    assert len(functions) == 10 and sum(len(f["parameters"]) for f in functions) == 18
    fixed = [f["name"] for f in functions if not f["variadic"]]
    assert len(fixed) == 9
    assert [t["name"] for t in project["data_types"] if t["kind"] == "function_def"] == fixed
    assert not set(fixed).intersection(t["name"] for t in project["c_layouts"])
    target = "x86_64-unknown-linux-gnu" if abi == "lp64" else "i386-unknown-linux-gnu"
    clang = ["clang", "-I", HERE, "-target", target, "-ffreestanding", "-std=c11",
             "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-x", "c"]
    ast = json.loads(subprocess.check_output(clang + ["-Xclang", "-ast-dump=json", header], timeout=60))
    refs = {d["name"]: d for d in ast["inner"] if d["kind"] == "FunctionDecl"}
    assert set(refs) == {f["name"] for f in functions}
    declarations = [f'#include "{header.name}"']
    size_t = "unsigned long" if abi == "lp64" else "unsigned int"

    def check_type(item, spelling):
        expected = spelling.replace("const ", "").replace("uint32_t", "unsigned int").replace("size_t", size_t)
        assert item["type"].replace(" ", "") == expected.replace(" ", ""), (item, expected)
        if item["type"] == "void":
            assert item["size"] == 0
        else:
            declarations.append(f'_Static_assert(sizeof({spelling}) == {item["size"]}, "width");')

    for f in functions:
        declarations.append(f["declaration"])
        ref = refs[f["name"]]
        assert ref.get("variadic", False) == f["variadic"]
        check_type(f["return_type"], ref["type"]["qualType"].split("(")[0])
        params = [p for p in ref.get("inner", []) if p["kind"] == "ParmVarDecl"]
        assert len(params) == len(f["parameters"])
        for i, (p, arg) in enumerate(zip(params, f["parameters"])):
            assert arg["ordinal"] == i and arg.get("name") == p.get("name")
            check_type(arg, p["type"]["qualType"])
    subprocess.run(clang + ["-"], input="\n".join(declarations).encode(), check=True, timeout=60)
    path = directory / "prototypes.json"
    path.write_bytes(raw)
    assert payload(execute(binary, "workbench", path)) == project
    catalog = payload(execute(binary, "parse-c", header, "--abi", abi, "--html"))
    assert catalog["c_prototypes"] == functions
    comments = {t["name"]: t["comment"] for t in catalog["types"] if t["kind"] == "function"}
    assert comments == {f["name"]: f["declaration"] for f in functions}
    by_id = {t["id"]: t["name"] for t in catalog["types"]}
    assert {t["name"]: by_id[t["base"]] for t in catalog["types"] if t["kind"] == "function"} == {
        f["name"]: f["return_type"]["type"] for f in functions}
    assert [(by_id[r["parent"]], r["ordinal"], r["name"], by_id[r["type_id"]], r["length"])
            for r in catalog["details"]] == [(f["name"], p["ordinal"], p.get("name", ""), p["type"], p["size"])
                                              for f in functions for p in f["parameters"]]
    xml = execute(binary, "export-xml", path)
    assert b"trace_values" not in xml
    saved = directory / "prototypes.xml"
    saved.write_bytes(xml)
    assert json.loads(execute(binary, "import-xml", saved))["data_types"] == project["data_types"]
    extra = directory / "extra.h"
    extra.write_text("int second(void);")
    merged = json.loads(execute(binary, "parse-c", extra, "--abi", abi, "--project", path))
    assert merged["c_prototypes"][:-1] == functions and merged["c_prototypes"][-1]["name"] == "second"
    extra.write_text("struct Entry { int value; };")
    types = execute(binary, "parse-c", extra, "--abi", abi)
    plain = directory / "plain.json"
    plain.write_bytes(types)
    for source, base in [(header, plain), (extra, path)]:
        mixed = json.loads(execute(binary, "parse-c", source, "--project", base, "--abi", abi))
        assert mixed["c_prototypes"] == functions and any(t["name"] == "Entry" for t in mixed["c_layouts"])
    for name in ("trace_values", "sum"):
        extra.write_text(f"int {name}(void);")
        execute(binary, "parse-c", extra, "--abi", abi, "--project", path, status=1)
    if headless:
        log = ghidra_read(directory, xml, "CParsePrototypes.java", fixed)

        def shape(item):
            root = item["type"].split("*")[0].strip()
            name = {"unsigned int": "uint", "unsigned long": "ulonglong",
                    "unsigned long long": "ulonglong"}.get(root, root)
            return str(item["size"]), str(item["type"].count("*")), name

        returns = {(f["name"], str(f["variadic"]).lower(), *shape(f["return_type"])) for f in functions}
        args = {(f["name"], str(p["ordinal"]), p.get("name", f'param_{p["ordinal"]+1}'), *shape(p))
                for f in functions for p in f["parameters"]}
        got = set(re.findall(r"CP_RETURN (\w+) (\w+) (\d+) (\d+) (\w+)", log))
        actual = set(re.findall(r"CP_ARG (\w+) (\d+) (\w+) (\d+) (\d+) (\w+)", log))
        assert got == returns, (got ^ returns, log[-1200:])
        assert actual == args, (actual ^ args, log[-1200:])
    print(f"{abi} verified 10 prototypes and 18 parameters with Clang, project merge, browser, XML"
          + (" and Ghidra (9 XML, 1 CParser)" if headless else ""))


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
            check_prototypes(binary, abi, args.headless, directory)
            check_packing(binary, abi, args.headless, directory)
        check_merge(binary, directory)
        if args.bulk:
            check_bulk(binary, directory)
        invalid = directory / "invalid.h"
        for suffix in [
            "struct T { unsigned value:0; };", "struct T { int value, value; };",
            "struct T { Unknown x; };", "struct Loop { struct Loop next; };",
            "struct T { int *a[0]; };", "struct T { int a[2147483647]; };",
            "struct T { int a[]; };", "struct T { void (*callback)(void); };",
            "#pragma pack(3)", "#pragma pack(32)", "#pragma pack(-1)", "#pragma pack(show)",
            "#pragma pack(push,)", "#pragma pack(pop)", "#pragma pack(push, 1)",
            "#pragma pack(push, named, 1)\n#pragma pack(pop, other)",
            "#pragma pack(push, 1)\n#pragma pack(pop, 2)",
            "#pragma pack(1) bad", "#pragma pack(1\n)", "#pragma pack(1);",
            "struct S { char x;\n#pragma pack(1)\nint y; };",
            "typedef int Z; #pragma pack(1)", "#pragma pack(CAP)", "#pragma once",
            "/* unclosed", "enum E { A = 2147483647, B };",
            "typedef int I; typedef short I;",
            "int legacy();", "int bad(...);", "void bad(void, int);", "int repeat(int x, int x);",
            "int callback(int (*fn)(int));", "int dimensions(int m[2][3]);", "int body(void) { return 1; }",
            "int bad(int, ..., int);", "typedef int Vector[4]; Vector bad(void);",
            "int repeated(void); int repeated(void);", "struct { int v; } anonymous(void);",
            "int scoped(struct Local *p); struct Local { int x; };", "int hidden(int Good, const Good value);",
            "void f(void v);", "int f(int x,);", "int f(int a[0]);",
            "int longlist(" + ",".join(["int"] * 257) + ");",
        ]:
            invalid.write_text("typedef int Good;\n" + suffix)
            execute(binary, "parse-c", invalid, status=1)
        execute(binary, "parse-c", HEADER, "--abi", "other", status=2)
        print("Invalid and unsupported declarations refused without partial output")


if __name__ == "__main__":
    main()
