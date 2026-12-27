"""Compile C11 exports and compare their layout assertions to Ghidra's stored records."""
import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from slot import slot
from typeview_check import fixture, run


def reference(ghidra, archives):
    jars = sorted((ghidra / "Framework").glob("*/lib/*.jar"))
    if not jars:
        raise ValueError(f"Missing Ghidra framework jars under {ghidra}")
    source = Path(__file__).with_name("cheader_reference.java")
    with tempfile.TemporaryDirectory() as tmp, slot("ghidra"):
        cp = os.pathsep.join(map(str, [tmp, *jars]))
        subprocess.run(["javac", "-proc:none", "-classpath", cp, "-d", tmp, source],
                       timeout=60, check=True)
        data = subprocess.check_output(
            ["java", "-Djava.awt.headless=true", f"-Djava.io.tmpdir={tmp}",
             "-cp", cp, "HeaderReference", *archives], timeout=120)
    results = [json.loads(line[7:]) for line in data.splitlines() if line.startswith(b"HEADER ")]
    assert len(results) == len(archives)
    return results


def compile_c(data, target=None):
    command = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-x", "c"]
    if target:
        command += ["-target", target]
    subprocess.run([*command, "-"], input=data, check=True, timeout=90)


def check_layout(data, ref):
    # Every assertion parsed here has already been evaluated by Clang.
    text = data.decode("ascii")
    sections = re.split(r"^#define SANG_TYPE_\d+_(\d+)\n", text, flags=re.M)
    bodies = dict(zip(map(int, sections[1::2]), sections[2::2]))
    assert len(sections) == 1 + 2 * len(bodies) == 1 + 2 * len(ref["types"])
    fields = defaultdict(list)
    for parent, *info in ref["fields"]:
        fields[parent].append(info)
    counts = Counter(opaque=text.count("/* opaque type "))
    for key, name, kind, size, alignment in ref["types"]:
        body = bodies[key]
        if size == 0:
            assert "zero stored length, declaration only." in body
            counts["forward only"] += 1
            continue
        match = re.match(r"(struct|union) (\w+) \{", body)
        assert match and match[1] == kind, name
        tag = f"{kind} {match[2]}"
        assert match[2] in (name, f"sang_type_{key}"), tag
        assert f'_Static_assert(sizeof({tag}) == {size},' in body, tag
        if alignment > 0:
            assert f'_Static_assert(_Alignof({tag}) == {alignment},' in body, tag
        counts["definitions"] += 1
        actual = [(n, int(off), int(width)) for n, off, width in re.findall(
            rf'_Static_assert\(__builtin_offsetof\({tag}, (\w+)\) == (\d+), .*\n'
            rf'_Static_assert\(sizeof\(\(\({tag} \*\)0\)->\1\) == (\d+), ', body)
                  if not n.startswith("sang_bits_")]
        expected = []
        for _, field, off, width, tid in sorted(fields[key], key=lambda row: row[0]):
            if tid >> 56 == 9:
                counts["bit records"] += 1
            elif width == 0:
                counts["zero length"] += 1
            else:
                expected.append((field, off, width))
        assert len(expected) == len(actual), (tag, len(expected), len(actual))
        for (want, off, width), (got, at, length) in zip(expected, actual):
            assert (off, width) == (at, length), (tag, want, got, off, at, width, length)
            if got != want:
                assert re.fullmatch(r"sang_field_\d+", got), (tag, want, got)
                counts["renamed fields"] += 1
            counts["ordinary fields"] += 1
    return counts


def smoke(binary, ghidra):
    root = ghidra / "Features/Base/data/typeinfo"
    rust = root / "rust/rust-common.gdt"
    string = run(binary, "export-c", rust, "String")
    assert string == run(binary, "export-c", rust, "/rust-common-types.h/String")
    assert b"unsigned char *data_ptr;" in string and b"struct Str;" not in string
    compile_c(string * 2 + b'\n_Static_assert(sizeof(struct String) == 24, "String");')
    attr = run(binary, "export-c", root / "generic/generic_clib.gdt", "pthread_attr_t")
    assert b"union pthread_attr_t {" in attr and b"char __size[36];" in attr
    compile_c(attr)
    run(binary, "export-c", rust, "missing", status=1)
    run(binary, "export-c", rust, "", status=2)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "test.gdt"
        path.write_bytes(fixture())
        root_header = run(binary, "export-c", path, "/dir/Root")
        assert root_header.index(b"union Child {") < root_header.index(b"struct Root {")
        assert b"union Child direct;" in root_header and b"union Child *child;" in root_header
        assert b"<script" not in root_header and b"unexpected" not in root_header
        for target in ("i386-unknown-linux-gnu", "x86_64-unknown-linux-gnu"):
            compile_c(root_header, target)
        path.write_bytes(fixture(empty=True))
        run(binary, "export-c", path, status=1)
        path.write_bytes(fixture()[:80])
        run(binary, "export-c", path, status=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--ghidra", type=Path, default=Path("/Applications/ghidra_12.0.3/Ghidra"))
    parser.add_argument("--all", action="store_true", help="compare all installed GDTs using Ghidra and Clang")
    args = parser.parse_args()
    binary = args.binary.resolve()
    smoke(binary, args.ghidra)
    print("C headers passed lookup, nested definitions, 32/64-bit pointer layouts and error cases")
    if args.all:
        archives = sorted(args.ghidra.rglob("*.gdt"))
        if not archives:
            raise ValueError("No installed type archives")
        counts = Counter()
        for archive, ref in zip(archives, reference(args.ghidra, archives)):
            data = run(binary, "export-c", archive)
            compile_c(data)
            counts.update(check_layout(data, ref))
        print(f"{len(archives)} archives compiled and compared with Ghidra, {dict(counts)}")


if __name__ == "__main__":
    main()
