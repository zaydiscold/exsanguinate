"""Compare the native JVM class-file model with javap on synthetic Java."""

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory


DEMO = """package demo;

interface Operation {
    int unary(int n);
    default int one() { return 1; }
}
class Parent { }
public abstract class Example extends Parent implements Operation {
    public static final long WIDE = 0x1234567887654321L;
    static final double FRACTION = 123.125;
    static final String OPAQUE = "\\uD800";
    private int[][] matrix = {{7}};
    protected String café;
    public int 𐐀;
    static int counter = 2;

    public abstract int abstractOnly(String x);
    public native byte[] nativeOnly(int[] x);

    public int unary(int n) {
        try {
            return matrix[n][0] + counter;
        } catch (IndexOutOfBoundsException caught) {
            return -1;
        }
    }

    public int overload(int n) { return n + 1; }
    public long overload(long n) { return n + WIDE; }
    public int 𐐀() { return 𐐀; }
    public Runnable action() { return () -> counter++; }
    public static class Nested { public final int value = 7; }
}
"""


def run(*args):
    result = subprocess.run(args, capture_output=True, encoding="utf-8", timeout=45)
    assert result.returncode == 0, (args, result.stderr, result.stdout)
    return result.stdout


def javap(path):
    """Read headers, declarations and displayed Code metadata from javap -v."""
    text = run("javap", "-J-Dfile.encoding=UTF-8", "-p", "-v", path)
    head, body = text.split("\n{\n", 1)
    body, tail = body.split("\n}", 1)

    def header(key, pattern):
        return re.search(r"^  " + key + r":\s*" + pattern, head, re.M).group(1)

    name = header("this_class", r"#\d+\s+// (.+)$")
    superclass = re.search(r"^  super_class:\s*#\d+\s+// (.+)$", head, re.M)
    source = re.search(r'^SourceFile: "(.+)"$', tail, re.M)
    fields, methods = [], []
    for declaration, member in re.findall(r"^  (\S[^\n]*;)$\n(.*?)(?=^  \S|\Z)", body, re.M | re.S):
        descriptor = re.search(r"^    descriptor: (.+)$", member, re.M).group(1)
        flags = int(re.search(r"^    flags: \(0x([0-9a-f]+)\)", member, re.M).group(1), 16)
        row = {"descriptor": descriptor, "access_flags": flags}
        if descriptor.startswith("("):
            detail = re.search(r"^      stack=(\d+), locals=(\d+),", member, re.M)
            code = None
            if detail:
                instructions = re.findall(r"^ {7,9}(\d+):\s+([a-z_0-9]+)", member, re.M)
                pc, opcode = instructions[-1]
                assert opcode in {"return", "ireturn", "lreturn", "areturn", "athrow"}, instructions
                code = {
                    "length": int(pc) + 1,
                    "max_stack": int(detail.group(1)),
                    "max_locals": int(detail.group(2)),
                    "lines": [
                        {"pc": int(pc), "line": int(line)}
                        for line, pc in re.findall(r"^        line (\d+): (\d+)$", member, re.M)
                    ],
                }
            method = declaration.split("(", 1)[0].split()[-1]
            name_for_method = "<init>" if method == name.replace("/", ".") else method
            row["name"] = "<clinit>" if declaration == "static {};" else name_for_method
            row["code"] = code
            methods.append(row)
        else:
            row["name"] = declaration[:-1].split()[-1]
            fields.append(row)
    return {
        "bloodwork_jvm_class": 1,
        "name": name,
        "superclass": superclass.group(1) if superclass else None,
        "minor_version": int(header("minor version", r"(\d+)$")),
        "major_version": int(header("major version", r"(\d+)$")),
        "access_flags": int(header("flags", r"\(0x([0-9a-f]+)\)"), 16),
        "source_file": source.group(1) if source else None,
        "fields": fields,
        "methods": methods,
    }


def layout(data):
    """Independently locate raw attribute headers since javap omits file offsets."""
    def word(at):
        return struct.unpack_from(">H", data, at)[0]

    at, cp_count = 10, word(8)
    names = {}
    index = 1
    while index < cp_count:
        tag = data[at]
        at += 1
        if tag == 1:
            size = word(at)
            names[index] = (at + 2, data[at + 2:at + 2 + size])
            at += 2 + size
        else:
            at += {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4,
                   12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}[tag]
            index += tag in (5, 6)
        index += 1

    def attributes(at):
        count = word(at)
        at += 2
        rows = []
        for _ in range(count):
            index, size = struct.unpack_from(">HI", data, at)
            _, name = names[index]
            rows.append((name, at + 6, size))
            at += 6 + size
        return at, rows

    class_header = at
    at += 8 + 2 * word(at + 6)
    methods = []
    for is_method in (False, True):
        count = word(at)
        at += 2
        for _ in range(count):
            descriptor_index = word(at + 4)
            at, attrs = attributes(at + 6)
            if is_method:
                code = next(((start, size) for name, start, size in attrs if name == b"Code"), None)
                methods.append((descriptor_index, code))
    at, attrs = attributes(at)
    assert at == len(data)
    return class_header, names, methods, attrs


def check_class(binary, path, interfaces):
    raw = path.read_bytes()
    expected = javap(path)
    _, _, layouts, _ = layout(raw)
    assert len(layouts) == len(expected["methods"])
    for (_, location), method in zip(layouts, expected["methods"]):
        if location is not None:
            start, _ = location
            size = struct.unpack_from(">I", raw, start + 4)[0]
            assert method["code"]["length"] == size
            method["code"].update(offset=start + 8, end=start + 8 + size)
        else:
            assert method["code"] is None
    expected["interfaces"] = interfaces
    actual = json.loads(run(binary, "jvm", path))
    assert actual == expected, (path, actual, expected)
    return actual


def check_rejections(binary, work, raw, module):
    def reject(path, reason, code=1):
        result = subprocess.run([binary, "jvm", path], capture_output=True, timeout=10)
        assert result.returncode == code and not result.stdout and reason in result.stderr, result

    def changed(at, chunk):
        return raw[:at] + chunk + raw[at + len(chunk):]

    class_header, names, methods, attrs = layout(raw)
    descriptor, (code_start, _) = methods[0]
    source, _ = next((start, size) for name, start, size in attrs if name == b"SourceFile")
    code_size = struct.unpack_from(">I", raw, code_start + 4)[0]
    exceptions_at = code_start + 8 + code_size
    handlers = struct.unpack_from(">H", raw, exceptions_at)[0]
    first_code_attribute = exceptions_at + 4 + 8 * handlers
    assert names[struct.unpack_from(">H", raw, first_code_attribute)[0]][1] == b"LineNumberTable"
    first_line_pc = first_code_attribute + 8
    cases = [
        (b"BadMagic", changed(0, b"\0")),
        (b"Truncated", raw[:7]),
        (b"Truncated", raw[:-1]),
        (b"TrailingData", raw + b"\0"),
        (b"UnsupportedVersion", changed(6, b"\0\xff")),
        (b"UnsupportedVersion", changed(4, b"\xff\xff")),
        (b"UnsupportedConstant", changed(10, b"\x02")),
        (b"BadConstantIndex", changed(class_header + 2, b"\0\0")),
        (b"BadConstantIndex", changed(source, b"\0\0")),
        (b"BadDescriptor", changed(names[descriptor][0], b"Q")),
        (b"BadText", changed(names[descriptor][0], b"\x00")),
        (b"BadCode", changed(code_start + 4, b"\0\0\0\0")),
        (b"Truncated", changed(code_start - 4, b"\0\0\0\x07")),
        (b"BadAttribute", changed(source - 4, b"\0\0\0\x01")),
        (b"BadLineNumber", changed(first_line_pc, struct.pack(">H", code_size))),
    ]
    path = work / "refusal.class"
    for reason, data in cases:
        path.write_bytes(data)
        reject(path, reason)
    reject(module, b"UnsupportedModule")
    reject(work, b"exsanguinate jvm:", 2)
    path.write_bytes(bytes(4194305))
    reject(path, b"exsanguinate jvm:", 2)
    result = subprocess.run([binary, "jvm"], capture_output=True, timeout=10)
    assert result.returncode == 2 and not result.stdout and b"usage:" in result.stderr, result
    return len(cases) + 4


def check(binary, work):
    source = work / "Example.java"
    source.write_text(DEMO, encoding="utf-8")
    count = 0
    releases = [("17", "-g"), ("8", "-g:none")]
    compiler_major = int(re.search(r"javac (\d+)", run("javac", "-version")).group(1))
    if compiler_major >= 23:
        releases.append(("23", "-g"))
    for release, debug in releases:
        target = work / release
        target.mkdir()
        run("javac", "--release", release, "-encoding", "UTF-8", debug, "-d", target, source)
        for name, interfaces in (
            ("Example", ["demo/Operation"]),
            ("Example$Nested", []),
            ("Parent", []),
            ("Operation", []),
        ):
            result = check_class(binary, target / "demo" / (name + ".class"), interfaces)
            assert (result["source_file"] == "Example.java") == (debug == "-g")
            assert any(m["code"] and m["code"]["lines"] for m in result["methods"]) == (debug == "-g")
            count += 1
    root_source = work / "Object.java"
    root_source.write_text("package java.lang; public class Object { public Object() {} }\n", encoding="utf-8")
    run("javac", "--release", "8", "-g", "-d", work, root_source)
    assert check_class(binary, work / "java" / "lang" / "Object.class", [])["superclass"] is None
    count += 1
    module_source = work / "module-info.java"
    module_source.write_text("module demonstration.jvm {}\n", encoding="utf-8")
    run("javac", "--release", "17", "-d", work, module_source)
    specimen = work / "17" / "demo" / "Example.class"
    rejected = check_rejections(binary, work, specimen.read_bytes(), work / "module-info.class")
    print(f"jvm: {count} synthetic class models match javap and raw Code offsets, {rejected} refusal checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="exsanguinate-jvm-") as tmp:
        check(args.binary.resolve(), Path(tmp))


if __name__ == "__main__":
    main()
