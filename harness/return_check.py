"""Check AArch64 argument-preserving returns against fresh C and a declared void override."""
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
LLVM = Path("/opt/homebrew/opt/llvm/bin")
SOURCE = r"""
#define F __attribute__((noinline))
F char *move_until(char *dst, char *src) {
    for (unsigned long i = 0; ; i++) if (!(dst[i] = src[i])) return dst;
}
F void store_until(char *dst, char *src) {
    for (unsigned long i = 0; ; i++) if (!(dst[i] = src[i])) break;
    // Keep dst live at the exit without generating a machine instruction.
    __asm__ volatile("" : : "r"(dst));
}
F unsigned *move_words(unsigned *dst, unsigned *src) {
    for (unsigned long i = 0; ; i++) if (!(dst[i] = src[i])) return dst;
}
F char *report_source(char *dst, char *src) {
    for (unsigned long i = 0; ; i++) if (!(dst[i] = src[i])) return src;
}
F char *select_target(char *dst, char *src, int flag) {
    for (unsigned long i = 0; ; i++) if (!(dst[i] = src[i])) return flag ? dst : src;
}
F void store_one(char *dst, char *src) { *dst = *src; }
"""


def output(*args):
    return subprocess.check_output(args, text=True, timeout=60)


def check(binary, folder):
    src, lib, raw = (folder / name for name in ("probe.c", "probe.dylib", "text.bin"))
    src.write_text(SOURCE)
    sdk = output("xcrun", "--show-sdk-path").strip()
    output(LLVM / "clang", "-isysroot", sdk, "-arch", "arm64", "-O2", "-fno-vectorize",
           "-fno-slp-vectorize", "-dynamiclib", src, "-o", lib)
    functions = output(binary, "functions", lib).splitlines()
    output(LLVM / "llvm-objcopy", "--dump-section", f"__TEXT,__text={raw}", lib)
    text = raw.read_bytes()
    first = int(functions[0].split()[0], 16)
    code = {}
    for line in functions:
        address, size, symbol = line.split()
        start = int(address, 16) - first
        code[symbol] = text[start:start + int(size)]
    assert code["_store_until"] and code["_store_until"] == code["_move_until"], (
        "Clang no longer emits identical code for the pointer and void controls")

    sigs = output(binary, "sigs", lib)
    guessed = {line.split()[0] for line in sigs.splitlines() if "guessed" in line}
    assert guessed == {"_move_until", "_move_words", "_store_until"}, sigs
    listing = output(binary, "decomp", lib)
    bodies = {m[1]: m[2] for m in re.finditer(r"^\w+ (\w+)\([^\n]*\) \{(.*?)^\}", listing, re.M | re.S)}
    for name in ("move_until", "move_words", "store_until"):
        assert "return a1;" in bodies[name] and "return type is unknown" in bodies[name], listing
    assert "return a2;" in bodies["report_source"], listing
    assert "return;" in bodies["store_one"], listing

    trial = runpy.run_path(str(HERE / "decompiler_native_check.py"))
    path = folder / "override.xml"
    commands = ["lo fu store_until", "dec", "print C"]
    trial["fixture"](path, arch=trial["A64"], chunks=[(trial["LOW"], code["_store_until"].hex())],
                     symbols=[(trial["LOW"], "store_until")],
                     script=["parse line extern void store_until(char *dst, char *src);", *commands])
    declared = trial["run"](binary, "trial", path)
    assert declared.startswith("void store_until(") and "return;" in declared, declared
    assert "return type is unknown" not in declared and not re.search(r"\breturn\s+[^;]", declared), declared

    results = output(sys.executable, "-I", HERE / "roundtrip.py", binary, src, lib, "arm64", "300")
    assert "functions 6 agree 6 differ 0 not compared 0 runs agreeing 1800 " in results, results
    print(results.strip())
    print("Identical pointer and void bodies, explicit void override and distinct x0 exits verified.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]).resolve(), Path(tmp))
