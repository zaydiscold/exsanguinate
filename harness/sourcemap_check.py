"""Compare Exsanguinate with LLVM on locally built C fixtures only."""

import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile


def llvm(tool):
    return shutil.which(tool) or f"/opt/homebrew/opt/llvm/bin/{tool}"


DUMP = llvm("llvm-dwarfdump")
ADDR2LINE = llvm("llvm-addr2line")
OBJCOPY = llvm("llvm-objcopy")
MAIN = """int adjust(int);
int main(void) {
    volatile int n = 7;
    return adjust(n);
}
"""
HELPER = """int adjust(int x) {
    int y = x * 3;
    if (y > 10)
        y -= 4;
    return y;
}
"""
HEADER = """__attribute__((noinline)) static int tripled(int value) {
    return value * 3;
}
"""
V5_HELPER = '#include "include/ops.h"\n' + HELPER.replace("x * 3", "tripled(x)")


def run(root, *args):
    return subprocess.check_output(args, cwd=root, text=True)


def reference(dump):
    """Expand each LLVM sequence, resolving tied rows to the last live row."""
    expected = {0: None}
    starts = set()
    previous = None
    versions = set()
    for line in dump.splitlines():
        if line.startswith("debug_line["):
            assert previous is None
            names, directories, file_dirs = {}, {}, {}
        if match := re.fullmatch(r'\s*version:\s*(\d+)', line):
            version = int(match[1])
            versions.add(version)
        if match := re.fullmatch(r'include_directories\[\s*(\d+)\] = "(.*)"', line):
            directories[int(match[1])] = match[2]
        if match := re.fullmatch(r'file_names\[\s*(\d+)\]:', line):
            index = int(match[1])
        if match := re.fullmatch(r'\s*name: "(.*)"', line):
            names[index] = match[1]
        if match := re.fullmatch(r'\s*dir_index:\s*(\d+)', line):
            file_dirs[index] = int(match[1])
        if not line.startswith("0x"):
            continue
        address, number, column, file = line.split()[:4]
        pc = int(address, 16)
        if previous is not None:
            begin, source = previous
            assert 0 <= pc - begin < 4096
            for byte in range(begin, pc):
                expected.setdefault(byte, source)
        else:
            expected.setdefault(pc - 1, None)
        if "end_sequence" in line:
            expected.setdefault(pc, None)
            previous = None
        else:
            starts.add(pc)
            file = int(file)
            path = names[file]
            directory = file_dirs[file]
            if version == 5:
                base = directories[directory]
                if directory != 0:
                    base = os.path.join(directories[0], base)
                path = os.path.join(base, path)
            elif directory:
                path = os.path.join(directories[directory], path)
            # Boundary probes from an earlier sequence may precede code at this address.
            expected.pop(pc, None)
            previous = pc, (dict(file=path, line=int(number),
                                 column=int(column)) if int(number) else None)
    assert previous is None and len(starts) >= 2
    return starts, expected, versions


def check(root, binary, image, wanted_versions, wanted_files):
    starts, expected, versions = reference(run(root, DUMP, "--debug-line", image))
    assert versions == wanted_versions, (image, versions)
    assert {Path(s["file"]).name for s in expected.values() if s} == wanted_files
    pcs = sorted(expected, reverse=True) + [min(starts)]
    rows = json.loads(run(root, binary, "sourcemap", image, *map(hex, pcs)))
    assert [r["address"] for r in rows] == list(map(hex, pcs))
    actual = {int(r["address"], 16): r["source"] for r in rows}
    missed = [p for p in starts if expected[p] and actual[p] is None]
    wrong = [p for p in starts if actual[p] != expected[p] and p not in missed]
    errors = [(hex(p), expected[p], actual[p]) for p in expected if actual[p] != expected[p]]
    assert not errors, (image, errors[:4])
    assert json.loads(run(root, binary, "sourcemap", image, str(min(starts)))) == rows[-1:]

    mapped = [p for p, source in expected.items() if source]
    locations = run(root, ADDR2LINE, "-e", image, *map(hex, mapped)).splitlines()
    assert len(locations) == len(mapped)
    for pc, location in zip(mapped, locations):
        path, line = location.rsplit(":", 1)
        want = expected[pc]
        assert (root / path).resolve() == (root / want["file"]).resolve() and int(line) == want["line"], (
            image, hex(pc), location, want)
    print(image, "correct", len(starts) - len(missed) - len(wrong), "omitted", len(missed),
          "wrong", len(wrong), "dwarfdump probes", len(expected), "addr2line probes", len(mapped))
    return min(starts)


def elf_sections(data):
    shoff, = struct.unpack_from("<Q", data, 40)
    entsize, count, strindex = struct.unpack_from("<HHH", data, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize)
                for i in range(count)]
    strbase = sections[strindex][4]
    return {data[strbase + sh[0]:data.index(b"\0", strbase + sh[0])].decode(): (sh[4], sh[5])
            for sh in sections}


def rejected(root, binary, args, status=1):
    result = subprocess.run([binary, "sourcemap", *args], cwd=root, capture_output=True)
    assert result.returncode == status and not result.stdout, (args, result)


def bad_v5(root, binary, image, pc):
    data = (root / image).read_bytes()
    sections = elf_sections(data)
    line, _ = sections[".debug_line"]
    strings, strings_len = sections[".debug_line_str"]
    prologue_end = line + 12 + struct.unpack_from("<I", data, line + 8)[0]
    table_formats = line + 18 + data[line + 17] - 1
    assert data[table_formats:table_formats + 4] == b"\x01\x01\x1f\x01"
    dir_offset = table_formats + 4
    file_dir_index = table_formats + 20
    assert data[table_formats + 8:table_formats + 16] == b"\x03\x01\x1f\x02\x0f\x05\x1e\x01"
    assert data[file_dir_index] == 0
    assert data[prologue_end:prologue_end + 5] == b"\x04\x00\x00\x09\x02"
    unit_end = line + 4 + struct.unpack_from("<I", data, line)[0]
    assert data[unit_end - 3:unit_end] == b"\x00\x01\x01"
    mutations = {
        "dwarf64": (line, b"\xff" * 4),
        "version6": (line + 4, b"\x06"),
        "invalid-address-size": (line + 6, b"\x03"),
        "address-width-mismatch": (line + 6, b"\x04"),
        "segmented": (line + 7, b"\x01"),
        "short-header": (line + 8, struct.pack("<I", 18)),
        "oversized-unit": (line, struct.pack("<I", len(data))),
        "bad-standard-length": (line + 18, b"\x01"),
        "bad-directory-index": (file_dir_index, b"\x7f"),
        "unsupported-path-form": (table_formats + 2, b"\x1a"),
        "invalid-string-offset": (dir_offset, struct.pack("<I", strings_len)),
        "unterminated-string": (strings, b"x" * strings_len),
        "invalid-utf8": (strings + struct.unpack_from("<I", data, dir_offset)[0], b"\xff"),
        "bad-file-index": (prologue_end + 1, b"\x7f"),
        "address-overflow": (prologue_end + 5, struct.pack("<Q", (1 << 64) - 2)),
        "open-sequence": (unit_end - 1, b"\x7f"),
    }
    for name, (offset, replacement) in mutations.items():
        broken = bytearray(data)
        broken[offset:offset + len(replacement)] = replacement
        (root / name).write_bytes(broken)
        rejected(root, binary, [name, hex(pc)])
    run(root, OBJCOPY, "--remove-section", ".debug_line_str", image, "missing-line-str")
    rejected(root, binary, ["missing-line-str", hex(pc)])
    run(root, OBJCOPY, "--compress-debug-sections=zlib", image, "compressed")
    rejected(root, binary, ["compressed", hex(pc)])
    print(f"{len(mutations) + 2} malformed or unsupported v5 image checks passed")


def alternate_path_forms(root, binary):
    # Re-encode the two path fields in a single-unit Clang table. Keep the line opcodes
    # unchanged so the tool comparisons still refer to the same compiled instructions.
    (root / "one.c").write_text(MAIN.replace("adjust(n)", "n").replace("int adjust(int);\n", ""))
    run(root, "clang", "-target", "x86_64-linux-gnu", "-gdwarf-5", "-c", "one.c")
    run(root, "ld.lld", "-e", "main", "one.o", "-o", "one.elf")
    data = (root / "one.elf").read_bytes()
    raw = {name: data[offset:offset + size] for name, (offset, size) in elf_sections(data).items()}
    unit = raw[".debug_line"]
    strings = raw[".debug_line_str"]
    debug_strings = raw[".debug_str"]
    length, = struct.unpack_from("<I", unit, 8)
    table = 18 + unit[17] - 1
    assert unit[table:table + 4] == b"\x01\x01\x1f\x01"
    assert unit[table + 8:table + 16] == b"\x03\x01\x1f\x02\x0f\x05\x1e\x01"
    for form, name in [(0x08, "inline"), (0x0e, "strp")]:
        prologue = bytearray(unit[12:12 + length])
        for field in (table + 10, table + 2):
            offset = field - 12
            at = offset + (6 if field == table + 10 else 2)
            index, = struct.unpack_from("<I", prologue, at)
            prologue[offset] = form
            prologue[at:at + 4] = (strings[index:strings.index(b"\0", index) + 1]
                                  if form == 0x08 else struct.pack("<I", len(debug_strings) + index))
        payload = unit[4:8] + struct.pack("<I", len(prologue)) + prologue + unit[12 + length:]
        (root / "line.bin").write_bytes(struct.pack("<I", len(payload)) + payload)
        (root / "str.bin").write_bytes(debug_strings + strings)
        image = f"{name}.elf"
        run(root, OBJCOPY, "--update-section", ".debug_line=line.bin",
            "--update-section", ".debug_str=str.bin", "--remove-section", ".debug_line_str", "one.elf", image)
        check(root, binary, image, {5}, {"one.c"})


def main(binary):
    with tempfile.TemporaryDirectory(dir=binary.parent) as tmp:
        root = Path(tmp)
        (root / "main.c").write_text(MAIN)
        (root / "include").mkdir()
        (root / "include/ops.h").write_text(HEADER)
        for version, opt in [(2, 0), (3, 0), (4, 0), (4, 2), (5, 0), (5, 2)]:
            (root / "helper.c").write_text(V5_HELPER if version == 5 else HELPER)
            files = {"main.c", "helper.c"} | ({"ops.h"} if version == 5 else set())
            stem = f"v{version}-O{opt}"
            flags = [f"-gdwarf-{version}", f"-O{opt}", "-c", "main.c", "helper.c"]
            if version == 5:
                flags.insert(0, "-ffunction-sections")
            run(root, "clang", "-target", "x86_64-linux-gnu", *flags)
            elf = stem + ".elf"
            run(root, "ld.lld", "-e", "main", "main.o", "helper.o", "-o", elf)
            first_pc = check(root, binary, elf, {version}, files)
            if version == 5 and opt == 0:
                shutil.copyfile(root / "main.o", root / "main-elf.o")
                bad_v5(root, binary, elf, first_pc)
                run(root, "clang", "-target", "x86_64-linux-gnu", "-gdwarf-4", "-c", "main.c")
                run(root, "ld.lld", "-e", "main", "main.o", "helper.o", "-o", "mixed.elf")
                check(root, binary, "mixed.elf", {4, 5}, files)
            run(root, "clang", *flags)
            run(root, "clang", "main.o", "helper.o", "-o", stem)
            run(root, "dsymutil", stem)
            check(root, binary, f"{stem}.dSYM/Contents/Resources/DWARF/{stem}", {version}, files)

        alternate_path_forms(root, binary)

        # Keep the same line table but remove PF_X from the fixture's load segments.
        for version in (4, 5):
            elf = f"v{version}-O0.elf"
            starts, _, _ = reference(run(root, DUMP, "--debug-line", elf))
            data = bytearray((root / elf).read_bytes())
            phoff, = struct.unpack_from("<Q", data, 32)
            size, count = struct.unpack_from("<HH", data, 54)
            for i in range(count):
                offset = phoff + size * i
                if struct.unpack_from("<I", data, offset)[0] == 1:
                    data[offset + 4] &= 0xfe
            (root / "nonexec.elf").write_bytes(data)
            pc = hex(min(starts))
            assert json.loads(run(root, binary, "sourcemap", "nonexec.elf", pc)) == [
                {"address": pc, "source": None}]
        print("non-executable address excluded for v4 and v5")
        for args, status in [(["main-elf.o", "0"], 1), (["main.o", "0"], 1), (["main.c", "0"], 1),
                             (["v4-O0.elf", "0", "bad"], 2), ([], 2)]:
            rejected(root, binary, args, status)
        print("5 command rejection checks passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
