"""Compare Exsanguinate with LLVM on locally built C fixtures only."""
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

DUMP = shutil.which("llvm-dwarfdump") or "/opt/homebrew/opt/llvm/bin/llvm-dwarfdump"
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


def run(root, *args):
    return subprocess.check_output(args, cwd=root, text=True)


def reference(dump):
    """Expand each sequence independently, resolving ties to the last row."""
    expected = {0: None}
    starts = set()
    previous = None
    for line in dump.splitlines():
        if line.startswith("debug_line["):
            names = {}
        if match := re.match(r"file_names\[\s*(\d+)\]", line):
            index = int(match[1])
        if match := re.match(r'\s*name: "([^"]+)"', line):
            names[index] = match[1]
        if not line.startswith("0x"):
            continue
        address, number, column, file = line.split()[:4]
        pc = int(address, 16)
        if previous is not None:
            begin, source = previous
            assert 0 <= pc - begin < 4096
            for byte in range(begin, pc):
                expected[byte] = source
        else:
            expected.setdefault(pc - 1, None)
        if "end_sequence" in line:
            expected.setdefault(pc, None)
            previous = None
        else:
            starts.add(pc)
            previous = pc, (dict(file=names[int(file)], line=int(number),
                                 column=int(column)) if int(number) else None)
    assert previous is None and len(starts) >= 2
    assert {s["file"] for s in expected.values() if s} == {"main.c", "helper.c"}
    return starts, expected


def check(root, binary, image):
    starts, expected = reference(run(root, DUMP, "--debug-line", image))
    pcs = sorted(expected, reverse=True) + [min(starts)]
    rows = json.loads(run(root, binary, "sourcemap", image, *map(hex, pcs)))
    assert [r["address"] for r in rows] == list(map(hex, pcs))
    actual = {int(r["address"], 16): r["source"] for r in rows}
    missed = [p for p in starts if expected[p] and actual[p] is None]
    wrong = [p for p in starts if actual[p] != expected[p] and p not in missed]
    errors = [(hex(p), expected[p], actual[p]) for p in expected if actual[p] != expected[p]]
    print(image, "correct", len(starts)-len(missed)-len(wrong), "omitted", len(missed),
          "wrong", len(wrong), "distinct probes", len(expected), "errors", len(errors))
    assert not errors, errors[:4]
    assert json.loads(run(root, binary, "sourcemap", image, str(min(starts)))) == rows[-1:]


def main(binary):
    with tempfile.TemporaryDirectory(dir=binary.parent) as tmp:
        root = Path(tmp)
        (root / "main.c").write_text(MAIN)
        (root / "helper.c").write_text(HELPER)
        for version, opt in [(2, 0), (3, 0), (4, 0), (4, 2), (5, 0)]:
            stem = f"v{version}-O{opt}"
            flags = [f"-gdwarf-{version}", f"-O{opt}", "-c", "main.c", "helper.c"]
            run(root, "clang", "-target", "x86_64-linux-gnu", *flags)
            elf = stem + ".elf"
            run(root, "ld.lld", "-e", "main", "main.o", "helper.o", "-o", elf)
            if version == 5:
                break
            check(root, binary, elf)
            run(root, "clang", *flags)
            run(root, "clang", "main.o", "helper.o", "-o", stem)
            run(root, "dsymutil", stem)
            check(root, binary, f"{stem}.dSYM/Contents/Resources/DWARF/{stem}")
        # Keep the same line table but remove PF_X from the fixture's load segments.
        starts, _ = reference(run(root, DUMP, "--debug-line", "v4-O0.elf"))
        data = bytearray((root / "v4-O0.elf").read_bytes())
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
        print("non-executable address excluded")
        for args, status in [([elf, "0"], 1), (["main.o", "0"], 1),
                             (["main.c", "0"], 1), (["v4-O0.elf", "0", "bad"], 2), ([], 2)]:
            result = subprocess.run([binary, "sourcemap", *args], cwd=root, capture_output=True)
            assert result.returncode == status and not result.stdout, (args, result)
        print("5 rejection checks passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
