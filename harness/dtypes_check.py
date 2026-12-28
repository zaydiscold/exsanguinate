"""Compare Blood dtypes against the Ghidra C++ oracle.

    python3 -I harness/dtypes_check.py [--seed 1729] [--queries 260000]

Each of the four layouts gets an independent seeded pool and query stream.
The fixture check compares the result of each parse line, in fixture order.
Temporary input and output files are removed at the end of each scenario.
"""
import argparse
from itertools import zip_longest
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
HOME = Path(os.environ.get("GHIDRA_HOME", "/Applications/ghidra_12.0.3"))
DECOMPILER = HOME / "Ghidra/Features/Decompiler/src/decompile"
FIXTURES = DECOMPILER / "datatests"
LAYOUTS = (
    ("32le", "x86:LE:32:default:gcc", 4, 0),
    ("64le", "x86:LE:64:default:gcc", 8, 0),
    ("32be", "MIPS:BE:32:default:default", 4, 1),
    ("64be", "PowerPC:BE:64:default:default", 8, 1),
)


def build_judge(output):
    objects = sorted(p for p in (ROOT / "build/oracle/obj").glob("*.o") if p.stem != "consolemain")
    if not objects:
        raise SystemExit("Build the Ghidra oracle objects with harness/oracle_build.sh first.")
    subprocess.run([
        "clang++", "-std=c++11", "-O2", "-arch", "arm64", "-D__TERMINAL__", "-DOPACTION_DEBUG",
        f"-I{DECOMPILER / 'cpp'}", str(ROOT / "harness/dtypes_judge.cc"),
        *(str(obj) for obj in objects), "-lz", "-o", str(output),
    ], check=True, cwd=ROOT, timeout=55)


def type_stream(seed, pointer_size, queries):
    rng = random.Random(seed)
    names = ("void", "bool", "uint1", "uint2", "uint4", "uint8", "int1", "int2", "int4",
             "int8", "float4", "float8", "float10", "float16", "xunknown1", "xunknown2",
             "xunknown4", "xunknown8", "code", "char", "wchar2", "wchar4")
    rows = [f"N {name}" for name in names]
    kind = {op: [] for op in "NPASUERFTBQ"}
    kind["N"] = list(range(len(rows)))

    def add(op, rest):
        kind[op].append(len(rows))
        rows.append(f"{op} {rest}")

    for i in range(180):
        op = rng.choice("PASUEFTRQ")
        usable = kind["N"][1:] + kind["P"] + kind["A"] + kind["S"] + kind["U"] + kind["E"] + kind["R"]
        children = kind["N"][1:] + kind["P"] + kind["S"] + kind["U"] + kind["E"]
        aggregates = kind["S"] + kind["U"] + kind["E"] + kind["A"]
        if op == "P":
            size = rng.choice([pointer_size] * 5 + [4, 8])
            add(op, f"{rng.choice(usable + kind['F'])} {size} {rng.choice([1, 1, 1, 2, 4])}")
        elif op == "A":
            add(op, f"{rng.choice(children)} {rng.randint(1, 5)}")
        elif op in "SU":
            positions = [rng.choice(usable) for _ in range(rng.randint(1, 4))]
            fields = " ".join(f"{k} m{j}" for j, k in enumerate(positions))
            add(op, f"{op}{i} {len(positions)} {fields}")
        elif op == "E":
            values = rng.sample(range(1, 127), rng.randint(1, 6))
            names_for_value = " ".join(f"{value} v{n}" for n, value in enumerate(values))
            add(op, f"E{i} {len(values)} {names_for_value}")
        elif op == "F":
            scalar = kind["N"][1:12] + kind["P"]
            parameters = [rng.choice(scalar) for _ in range(rng.randint(0, 3))]
            arguments = " ".join(map(str, parameters))
            add(op, f"{rng.choice([0] + scalar)} {len(parameters)} {rng.randrange(2)} {arguments}".strip())
        elif op == "T":
            add(op, f"{rng.choice(children)} 0 Alias{i}")
        elif op == "R" and kind["S"]:
            target = rng.choice(children)
            name = "-" if rng.randrange(2) else f"Relative{i}"
            add(op, f"{rng.choice(kind['S'])} {target} {pointer_size} 1 {rng.randint(1, 12)} {name}")
        elif op == "Q" and aggregates:
            add(op, f"{rng.choice(aggregates)} 0 {rng.randint(1, 3)}")
    add("A", "8 3")
    fixed_array = kind["A"][-1]
    add("S", f"ScopeRecord 2 8 padding {fixed_array} values")
    add("B", f"{fixed_array} {kind['S'][-1]}")
    add("A", "8 3")
    duplicate = kind["A"][-1]
    # Probes of the same family matter because top-level submeta often settles
    # unrelated comparisons before Ghidra examines any dependencies.
    pairs = [group for group in kind.values() if group]
    aggregates = kind["S"] + kind["A"]
    pointers = kind["P"] + kind["R"]
    walkable = list(range(len(rows)))
    total = len(rows)
    rows.append(f"I {fixed_array} {duplicate}")
    for offset in range(64):
        rows.extend(f"{op} {kind['B'][0]} {offset}" for op in ("W", "H"))
    for i in range(queries):
        family = i % 10
        if family <= 3:
            if family < 3:
                pool = rng.choice(pairs)
                a, b = rng.choice(pool), rng.choice(pool)
            else:
                a, b = rng.randrange(total), rng.randrange(total)
            rows.append(f"O {a} {b} {rng.choice([-1, 0, 1, 2, 10])}")
        elif family <= 5:
            rows.append(f"C {rng.randrange(total)} {rng.randrange(total)} "
                        f"{rng.randrange(2)} {rng.randrange(2)} {rng.choice([0, 0, 1, 3, 7])}")
        elif family <= 7:
            pointer = rng.choice(pointers)
            offset = rng.choice([-1, -8, 0, 1, rng.randint(-128, 256)])
            rows.append(f"D {pointer} {offset} {rng.randrange(2)}")
        elif family == 8:
            rows.append(f"W {rng.choice(walkable)} {rng.randint(0, 96)}")
        else:
            rows.append(f"H {rng.choice(aggregates)} {rng.randint(-32, 192)}")
    # These values are installed in small Ghidra p-code expressions only in the
    # judge. The Blood driver receives the corresponding local facts.
    small = [1, 2, 3, 6, 7, 14, 15, 19, 20]
    for _ in range(max(22, min(2048, queries // 4))):
        def facts():
            return (rng.choice(small), rng.randrange(22), rng.choice(small), rng.randrange(4),
                    rng.choice(small), rng.randrange(4))
        rows.append("G " + " ".join(map(str, (*facts(), *facts()))))
    rows.append("J")
    return rows


def invoke_oracle(judge, directory, mode, images, rows=()):
    source = directory / "oracle-input"
    destination = directory / "oracle-output"
    source.write_text("".join(row + "\n" for row in rows))
    with source.open() as input_file, destination.open("w") as output_file:
        subprocess.run([judge, str(HOME), mode, *images], stdin=input_file, stdout=output_file,
                       check=True, timeout=55)
    return destination.read_text().splitlines()


def invoke_blood(directory, rows):
    source = directory / "inputs"
    dest = directory / "blood"
    source.write_text("\n".join(rows) + "\n")
    dest.unlink(missing_ok=True)
    run = subprocess.run([
        sys.executable, "-I", "harness/lane.py", "dtypes", "test", "--", "-k", "dtypes oracle rows",
    ], cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180,
       env=dict(os.environ, DTYPES_JUDGE_INPUT=str(source), DTYPES_JUDGE_OUTPUT=str(dest)))
    if run.returncode or not dest.is_file():
        print(run.stdout, file=sys.stderr)
        raise SystemExit("Blood differential driver failed")
    return dest.read_text().splitlines()


def compare(expected, actual, labels):
    differences = []
    count = 0
    compared = 0
    for i, (want, got) in enumerate(zip_longest(expected, actual)):
        if want is not None and got is not None:
            compared += 1
        if want != got:
            count += 1
            if len(differences) < 12:
                label = labels[i] if i < len(labels) else "<extra output>"
                differences.append((i + 1, label, want, got))
    return compared, count, differences


def verify(label, expected, actual, descriptions, corrupt=False):
    if corrupt:
        assert len(expected) >= 3 and len(expected) == len(actual)
        planted = {1, len(actual) // 2, len(actual)}
        altered = [row + " CORRUPT" if i in planted else row for i, row in enumerate(actual, 1)]
        _, count, differences = compare(expected, altered, descriptions)
        if count != 3 or {item[0] for item in differences} != planted:
            raise SystemExit(f"{label}: corruption detection failed: {count} {differences!r}")
        print(f"{label}: detected all three planted corruptions", flush=True)
    compared, count, differences = compare(expected, actual, descriptions)
    print(f"{label}: {compared:,} compared, {count:,} differences", flush=True)
    for line, description, want, got in differences:
        print(f"  row {line}: {description}\n    Ghidra: {want}\n    Blood:  {got}", file=sys.stderr)
    if count:
        raise SystemExit(1)
    return compared


def organization_xml(architecture):
    prefix, compiler = architecture.rsplit(":", 1)
    processors = HOME / "Ghidra/Processors"
    for definitions in sorted(processors.glob("*/data/languages/*.ldefs")):
        for language in ET.parse(definitions).getroot().findall("language"):
            if language.get("id") != prefix:
                continue
            for spec in language.findall("compiler"):
                if spec.get("id") != compiler:
                    continue
                path = definitions.parent / spec.attrib["spec"]
                data = ET.parse(path).getroot().find("data_organization")
                if data is not None:
                    return ET.tostring(data, encoding="unicode").replace("\n", " ").strip()
    return None


def xml_rows(width):
    return [
        "Z <def name='XMLAlias' format='oct'><typeref name='int4'/></def>",
        "Z <type name='XMLChar' size='1' metatype='uint' char='true'/>",
        "Z <type name='XMLWide' size='4' metatype='uint' utf='true'/>",
        "Z <type name='XMLEnum' size='4' metatype='enum_int'><val name='minus' value='-1'/><val name='plus' value='2'/></type>",
        "Z <type name='XMLArray' size='6' metatype='array' arraysize='3'><typeref name='int2'/></type>",
        f"Z <type name='XMLNode' size='16' metatype='struct'><field name='link' offset='0'><type name='' size='{width}' metatype='ptr'><typeref name='XMLNode'/></type></field><field name='value' offset='8'><typeref name='XMLAlias'/></field></type>",
        "Z <type name='XMLUnion' size='8' metatype='union'><field name='whole' offset='0'><typeref name='int8'/></field><field name='bytes' id='1' offset='0'><typeref name='XMLArray'/></field></type>",
        f"Z <type name='XMLRelative' size='{width}' metatype='ptrrel'><typeref name='XMLAlias'/><typeref name='XMLNode'/><off>8</off></type>",
        "Z <type name='XMLRoutine' size='1' metatype='code'/>",
        "Z <type name='XMLBits' size='8' metatype='spacebase' space='ram'><addr/></type>",
    ]


def normalize_xml(row):
    if not row.startswith("Z "):
        return row
    node = ET.fromstring(row[2:])
    for child in node.iter():
        pairs = sorted(child.attrib.items())
        child.attrib.clear()
        child.attrib.update(pairs)
        if child.text is not None and not child.text.strip():
            child.text = None
        if child.tail is not None and not child.tail.strip():
            child.tail = None
    return "Z " + ET.tostring(node, encoding="unicode")


def random_scenario(judge, directory, label, architecture, width, endian, seed, queries, corrupt):
    image = directory / "image.xml"
    image.write_text(f'<binaryimage arch="{architecture}"><bytechunk space="ram" offset="0x1000">00</bytechunk></binaryimage>')
    script = type_stream(seed, width, queries)
    xml_data = organization_xml(architecture)
    if xml_data is not None:
        script.append("Y " + xml_data)
    script.extend(xml_rows(width))
    result = invoke_oracle(judge, directory, "random", [image], script)
    config, *expected = result
    words = config.split()
    if words[0] != "CFG" or int(words[1]) != width or int(words[5]) != endian:
        raise SystemExit(f"{label}: unexpected architecture configuration {config}")
    actual = invoke_blood(directory, [config, *script])
    if len(expected) != len(script):
        raise SystemExit(f"{label}: Ghidra emitted {len(expected)} rows for {len(script)} inputs")
    return verify(label, list(map(normalize_xml, expected)), list(map(normalize_xml, actual)), script, corrupt)


def fixture_scenario(judge, directory, corrupt):
    paths = sorted(FIXTURES.glob("*.xml"))
    if len(paths) != 79:
        raise SystemExit(f"Expected 79 datatests, found {len(paths)}")
    raw = invoke_oracle(judge, directory, "fixtures", paths)
    configs = [line for line in raw if line.startswith("CFG ") or line == "EMPTY"]
    expected = [line for line in raw if not line.startswith("CFG ") and line != "EMPTY"]
    rows, descriptions = [], []
    if len(configs) != len(paths):
        raise SystemExit(f"Ghidra opened {len(configs)} fixtures, expected {len(paths)}")
    for path, config in zip(paths, configs):
        commands = list(ET.parse(path).iter("com"))
        needed = any((node.text or "").startswith("parse line ") for node in commands)
        if needed != (config != "EMPTY"):
            raise SystemExit(f"{path.name}: Ghidra and Python disagree on declaration presence")
        if not needed:
            continue
        rows.append(config)
        for node in commands:
            command = (node.text or "").replace("\r", "").replace("\n", " ")
            if command.startswith("parse line "):
                rows.append("DECL " + command[11:])
                descriptions.append(f"{path.name}: {command}")
            elif command.startswith("pointer setting "):
                rows.append("REL " + command[16:])
    if len(expected) != len(descriptions):
        raise SystemExit(f"Ghidra parsed {len(expected)} declarations, expected {len(descriptions)}")
    actual = invoke_blood(directory, rows)
    return verify(f"{len(paths)} fixtures", expected, actual, descriptions, corrupt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=1729)
    parser.add_argument("--queries", type=int, default=260000, help="Per layout")
    parser.add_argument("--layout", choices=tuple(row[0] for row in LAYOUTS))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--fixtures-only", action="store_true")
    mode.add_argument("--random-only", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="Check exact detection of three injected output corruptions")
    args = parser.parse_args()
    if args.queries < 1:
        parser.error("--queries must be positive")
    with tempfile.TemporaryDirectory(prefix="bloodwork-dtypes-") as temporary:
        directory = Path(temporary)
        judge = directory / "judge"
        build_judge(judge)
        count = 0
        if not args.fixtures_only:
            for i, (label, architecture, width, endian) in enumerate(LAYOUTS):
                if args.layout is None or args.layout == label:
                    count += random_scenario(judge, directory, label, architecture, width, endian,
                                             args.seed + i, args.queries, args.self_test)
        if not args.random_only:
            count += fixture_scenario(judge, directory, args.self_test)
        print(f"Total: {count:,} compared lines")


if __name__ == "__main__":
    main()
