"""Compare structured native C against the original x86-64 compiler examples on macOS."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from decompiler_native_check import A64, LOW, X64, fixture, run

HERE = Path(__file__).resolve().parent
DEFAULT = Path("/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests")


def passed(work, binary, folder):
    results = set()
    target = work / "listing.c"
    for xml in sorted(folder.glob("*.xml")):
        root = ET.parse(xml)
        if root.find("binaryimage").get("arch") not in {X64, A64}:
            continue
        trial = subprocess.run([binary, "datatest", "trial", xml], capture_output=True, timeout=30)
        if trial.returncode == 2 and not trial.stdout and b"InvalidSpec" in trial.stderr:
            continue
        trial.check_returncode()
        target.write_bytes(trial.stdout)
        report = subprocess.run([binary, "datatest", "check", xml, target],
                                capture_output=True, timeout=30)
        if report.returncode not in (0, 1, 2):
            raise AssertionError(report.stderr)
        checks = json.loads(report.stdout)["checks"]
        if len(checks) != len(root.findall("stringmatch")):
            raise AssertionError(xml)
        results.update((xml.name, i) for i, item in enumerate(checks) if item["status"] == "pass")
    if not results:
        raise AssertionError("Empty corpus or no matching native checks")
    return results


def original(xml, trampolines, entry=None):
    root = ET.parse(xml)
    assert root.find("binaryimage").get("arch") == X64
    chunks = {int(x.get("offset"), 0): bytes.fromhex(x.text)
              for x in root.findall("binaryimage/bytechunk")}
    if entry:
        symbol = root.find(f"binaryimage/symbol[@name='{entry}']")
        entry = int(symbol.get("offset"), 0)
        start = max(key for key in chunks if key <= entry)
        if start != entry:
            off = entry - start
            assert off < len(chunks[start])
            chunks[start], chunks[entry] = chunks[start][:off], chunks[start][off:]
    else:
        entry = min(chunks)
    source = [".text", ".globl _original"]
    end = min(chunks.keys() | trampolines.keys())
    for address in sorted(chunks.keys() | trampolines.keys()):
        assert address >= end
        if address > end:
            source.append(f".space {address-end}")
        if address == entry:
            source.append("_original:")
        if address in chunks:
            source.append(".byte " + ",".join(map(str, chunks[address])))
            end = address + len(chunks[address])
        else:
            # An external relative jump on x86-64 occupies five bytes.
            source.append(f"jmp _{trampolines[address]}")
            end = address + 5
    return "\n".join(source) + "\n"


def generated(xml, binary, entry):
    text = run(binary, "trial", xml)
    if not entry:
        return text
    body = re.search(rf"(?ms)^\w+ {re.escape(entry)}\([^\n]*\) \{{.*?^\}}", text)
    if body is None:
        raise AssertionError(text)
    return body[0]


def compare(work, xml, binary, c_name, args, support="", targets=None, start=0, count=10000,
            expected=("switch (", "default:"), entry=None):
    targets = targets or {}
    code = generated(xml, binary, entry)
    if not all(fragment in code for fragment in expected):
        raise AssertionError(code)
    # Rebind only the external addresses. Both implementations call the same stubs.
    for address, symbol in targets.items():
        code = re.sub(rf"\b0x{address:x}u?(?=\))", f"(uint64_t){symbol}", code)
    (work / "original.s").write_text(original(xml, targets, entry))
    (work / "check.c").write_text(f"""
#include "decomp_rt.h"
#include <stdio.h>
extern uint64_t original(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static uint64_t input, events;
{support}
{code}
int main(void) {{
    for (int i = {start}; i < {start + count}; ++i) {{
        input = (uint64_t)(int64_t)i;
        uint64_t x = ((uint64_t)(uint32_t)(i * 7919) << 32) | (uint32_t)i;
        events = 0;
        uint64_t wanted = original(x,0,0,0,0,0), previous = events;
        events = 0;
        uint64_t got = {c_name}({args});
        if (got != wanted || events != previous) {{
            fprintf(stderr, "i=%d, got %llu/%llu, expected %llu/%llu\\n", i, got, events, wanted, previous);
            return 1;
        }}
    }}
}}
""")
    subprocess.run(["clang", "-arch", "x86_64", "-O2", "-fwrapv", "-fno-strict-aliasing",
                    "-I", HERE, "original.s", "check.c", "-o", "check"], cwd=work, check=True)
    subprocess.run([work / "check"], cwd=work, timeout=15, check=True)
    print(f"{entry or xml.stem} agreed for {count:,} original and recompiled calls")


def trace(work, xml, binary, name, args, targets, *, entry=None, support="", expected=None):
    """Rebind the output functions and compare their exact ordered event bytes."""
    code = generated(xml, binary, entry)
    expected = expected or ("printf(", "else if (" if len(targets) > 1 else "for (")
    if not all(fragment in code for fragment in expected):
        raise AssertionError(code)
    for address, symbol in targets.items():
        code = re.sub(rf"\b0x{address:x}u?(?=\))", f"(uint64_t){symbol}", code)
    (work / "original.s").write_text(original(xml, targets, entry))
    # Non-PIC examples use absolute string addresses. Translate only within
    # the original non-code chunk and separately bind any named C data.
    strings = ET.parse(xml).findall("binaryimage/bytechunk")[1]
    data = bytes.fromhex(strings.text)
    base = int(strings.get("offset"), 0)
    aliases = []
    for token in set(re.findall(r"\bdata_[0-9a-f]+", code)):
        offset = int(token[5:], 16) - base
        assert 0 <= offset < len(data)
        aliases.append(f"#define {token} (uint64_t)(strings + {offset})")
    constants = ",".join(str(c) for c in data)
    (work / "check.c").write_text(f"""
#include "decomp_rt.h"
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
extern void original(int, int);
static const char strings[] = {{{constants}}};
static char trace[65536], saved[65536];
static unsigned used;
static void append(int kind, const char *text, int value) {{
    size_t length = strlen(text) + 1;
    if (used + length + 5 > sizeof trace) abort();
    trace[used++] = kind;
    memcpy(trace + used, text, length);
    used += length;
    memcpy(trace + used, &value, 4);
    used += 4;
}}
void observe(const char *fmt, ...) {{
    if ((uintptr_t)fmt - {base} < sizeof strings) fmt = strings + ((uintptr_t)fmt - {base});
    int value = 0;
    if (strstr(fmt, "%d")) {{
        va_list ap;
        va_start(ap, fmt);
        value = va_arg(ap, int);
        va_end(ap);
    }}
    append(1, fmt, value);
}}
uint64_t message(uint64_t p) {{ append(2, (const char *)p, 0); return 0; }}
#define printf observe
{chr(10).join(aliases)}
{support}
{code}
int main(void) {{
    int bounds[] = {{-7,-1,0,1,10,11,21,27,29,31,37,100,103,200,201,300,301}};
    for (unsigned i = 0; i < 1000; ++i) {{
        int a = i % 3 ? bounds[(i / 17) % 17] : (int)(i % 331) - 12;
        int b = bounds[i % 17];
        used = 0;
        original(a,b);
        unsigned wanted = used;
        memcpy(saved, trace, used);
        used = 0;
        {name}({args});
        if (used != wanted || memcmp(saved, trace, used)) {{
            fprintf(stderr, "event mismatch for %d, %d\\n", a, b);
            return 1;
        }}
    }}
}}
""")
    subprocess.run(["clang", "-arch", "x86_64", "-O2", "-fwrapv", "-I", HERE,
                    "original.s", "check.c", "-o", "check"], cwd=work, check=True)
    subprocess.run([work / "check"], cwd=work, timeout=15, check=True)
    print(f"{entry or xml.stem} agreed for 1,000 event traces")


def installed(work, binary, folder):
    trace(work, folder / "elseif.xml", binary, "testElseIf", "a,b",
          {0x100580: "message", 0x100590: "observe"})
    trace(work, folder / "forloop_varused.xml", binary, "forloop_loopvarused", "a",
          {0x400440: "observe"})
    inline = folder / "inline.xml"
    # The original chunk also contains an unrelated puts call, so supply
    # that relocation even when the selected entry never executes it.
    compare(work, inline, binary, "add100", "x", start=-1000, entry="add100",
            targets={0x101000: "puts"}, expected=("Inlined function: add50",))
    compare(work, inline, binary, "collatz", "x", start=1, entry="collatz",
            targets={0x101000: "puts"}, expected=("Inlined function: collatz1", "Could not inline here"))
    # Only the first branching body can be inlined. Rebind the second
    # call to a separately written comparison and compare both event streams.
    trace(work, inline, binary, "twohard", "a", {0x101000: "observe"}, entry="twohard",
          expected=("Inlined function: compare", "Could not inline here", 'puts("TEN")', "compare("),
          support="""
#define puts observe
static void compare(int32_t a, int32_t b, uint64_t p) {
    if (a < b) observe((const char *)p);
}
""")
    compare(work, folder / "ifswitch.xml", binary, "testval", "x", start=-1000)
    compare(work, folder / "switchloop.xml", binary, "switchloop", "(uint32_t)x")
    targets = {0x101000: "get_value_byref", 0x101008: "casefuncmany",
               0x101010: "casefunc0", 0x101018: "casefunc1", 0x101020: "casefunc2",
               0x101028: "casefunc3", 0x101030: "casefuncdefault"}
    stubs = """
double get_value_byref(uint64_t p, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) {
    *(uint32_t *)p = (uint32_t)((input % 17) - 2);
    events = 1;
    return 4.0;
}
"""
    for n, symbol in enumerate(list(targets.values())[1:], 2):
        stubs += f"uint64_t {symbol}(double arg) {{ events = events * 16 + {n}; return {n}; }}\n"
    compare(work, folder / "switchind.xml", binary, "switchind", "x,0,0,0,0,0", stubs, targets)
    # Negative starts immediately above -10 exercise the signed cases.
    # -10 itself intentionally does not terminate in the original.
    stubs = """
uint64_t supply(uint64_t p, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) {
    events++;
    ((uint64_t *)p)[0] = input != 97;
    ((uint64_t *)p)[2] = input;
    return 0;
}
"""
    compare(work, folder / "switchmulti.xml", binary, "switchmulti", "x,0,0,0,0,0",
            stubs, {0x101000: "supply"}, start=-9)


def state_loop(keep):
    """A three-entry relative table with a shared update and optional read of the original seed."""
    code = bytearray.fromhex("4189f831c9488d1500000000")
    head = len(code)
    code.extend(bytes.fromhex("83f90373004863048a4801d0ffe0"))
    starts = []
    exits = []
    for i, delta in enumerate([5, 17, 9]):
        starts.append(len(code))
        code.extend(bytes([0x41, 0x8d, 0x40, delta, 0xb9, i + 1, 0, 0, 0, 0xeb, 0]))
        exits.append(len(code))
    for end in exits:
        code[end - 1] = len(code) - end
    code.extend(bytes.fromhex("4189c0eb00"))
    code[-1] = (head - len(code)) & 255
    code[head + 4] = len(code) - head - 5
    code.extend(bytes.fromhex("4489c001f8c3" if keep else "4489c0c3"))
    table = len(code)
    struct.pack_into("<i", code, head - 4, table - head)
    for entry in starts:
        code.extend(struct.pack("<i", entry - table))
    return code.hex()


def synthetic(work, binary):
    xml = work / "flow.xml"
    for keep in (False, True):
        fixture(xml, chunks=[(LOW, state_loop(keep))], symbols=[(LOW, "advance")],
                script=["parse line extern uint4 advance(uint4 seed);", "lo fu advance", "print C"])
        text = run(binary, "trial", xml)
        if ("seed = seed + 5;" in text) == keep:
            raise AssertionError(text)
        compare(work, xml, binary, "advance", "x", count=1000, start=-500)
    for name, raw, op in [
        ("ratio", "89f899b90d000000f7f9c3", " / 0xd"),
        ("ratio64", "4889f84899b91300000048f7f9c3", " / 0x13"),
        ("rem64", "4889f84899b91300000048f7f94889d0c3", " % 0x13"),
        ("low_xor", "4889f83455c3", " ^ 0x55"),
        ("wide", "89f8ba01000000b90d000000f7f9c3", "div_wide_s32("),
    ]:
        path = work / (name + ".xml")
        fixture(path, chunks=[(LOW, raw)], symbols=[(LOW, name)], script=["lo fu " + name, "print C"])
        compare(work, path, binary, name, "x", count=1000, start=-500, expected=(op,))
    split = work / "split.xml"
    script = ["parse line extern int8 split(int4 input);", "lo fu split",
              "comment instr r0x4000 Hello a1", "comment instr r0x4001 wrong address",
              "comment instr r0x4040 Second arm", "comment instr r0x4005 */ unsafe",
              "dec", "print C"]
    chunks = [(LOW, "83ff05753bb807000000c3"), (LOW + 64, "b809000000c3")]
    fixture(split, chunks=chunks, symbols=[(LOW, "split")], script=script)
    text = run(binary, "trial", split)
    if text.count("/* Second arm */") != 1 or "wrong address" in text or "unsafe" in text:
        raise AssertionError(text)
    compare(work, split, binary, "split", "x", count=1000,
            expected=("if (input == 5)", "return 9;", "/* Hello a1 */"))
    # Both successors are separate chunks. Removing the fallthrough must
    # not silently convert the conditional into an unconditional branch.
    branch = (LOW, "83ff05753b")
    adjacent = (LOW + 5, "b807000000c3")
    fixture(split, chunks=[chunks[1], adjacent, branch], symbols=[(LOW, "split")], script=script)
    compare(work, split, binary, "split", "x", count=1000,
            expected=("if (input == 5)", "return 7;", "return 9;"))
    fixture(split, chunks=[branch, chunks[1]], symbols=[(LOW, "split")], script=script)
    run(binary, "trial", split, code=2)
    fixture(split, chunks=[branch, (LOW + 6, adjacent[1]), chunks[1]],
            symbols=[(LOW, "split")], script=script)
    run(binary, "trial", split, code=2)
    # cbz w0 followed by two disjoint mov/ret arms.
    fixture(split, arch=A64, chunks=[(LOW, "00020034"), (LOW + 4, "e0008052c0035fd6"),
                                     (LOW + 64, "20018052c0035fd6")],
            symbols=[(LOW, "split")], script=script)
    arm = run(binary, "trial", split)
    if not all(token in arm for token in ("if (", "return 7;", "return 9;", "/* Second arm */")):
        raise AssertionError(arm)
    jump = [(LOW, "eb3e"), chunks[1]]
    fixture(xml, chunks=jump, symbols=[(LOW, "split")], script=script)
    if "return 9;" not in run(binary, "trial", xml):
        raise AssertionError("Missed a direct branch across chunks")
    fixture(xml, chunks=jump, symbols=[(LOW, "split"), (LOW + 64, "other")], script=script)
    if "return 9;" in run(binary, "trial", xml):
        raise AssertionError("Crossed a named function boundary")
    # NOP is a valid instruction address even though it has no IL operation.
    fixture(xml, chunks=[jump[0], (LOW + 64, "90eb3d"), (LOW + 128, chunks[1][1])],
            symbols=[(LOW, "split")], script=script)
    text = run(binary, "trial", xml)
    if "return 9;" not in text or text.count("/* Second arm */") != 1:
        raise AssertionError(text)
    for data in ("b809000000", "e8bb000000", "7401", "ebbe"):
        fixture(xml, chunks=[jump[0], (LOW + 64, data)], symbols=[(LOW, "split")], script=script)
        run(binary, "trial", xml, code=2)
    print("Split branches preserve annotations, named entries stay separate, incomplete fragments refused")
    for setup, accepted in [("8d4707c3", True), ("8d4707c20800", False), ("48893c24c3", False)]:
        leaf = bytes.fromhex(setup)
        caller = LOW + len(leaf)
        both = leaf + b"\xe8" + struct.pack("<i", LOW - caller - 5) + b"\xc3"
        fixture(xml, chunks=[(LOW, both.hex())], symbols=[(LOW, "step"), (caller, "apply")],
                script=["lo fu apply", "dec", "print C", "option inline step", "dec", "print C",
                        "option inline step false", "dec", "print C"])
        text = run(binary, "trial", xml)
        parts = re.findall(r"(?ms)^\w+ apply\(.*?^\}", text)
        if len(parts) != 3 or parts[0] != parts[2] or "step(" not in parts[0]:
            raise AssertionError(text)
        if accepted:
            if "step(" in parts[1] or "Inlined function: step" not in parts[1] or " + 7" not in parts[1]:
                raise AssertionError(text)
        elif parts[0] != parts[1]:
            raise AssertionError(text)
    print("Inline selection scoped per print, stack-cleaning and overwritten returns remain ordinary calls")

    # cmp dword [rsp+12], 2, then reload after a conditional branch.
    # An escaping slot is essential, or promotion removes both loads.
    prefix = bytes.fromhex("4883ec18488d7c240ce8f20f0000837c240c02")
    suffix = bytes.fromhex("4883c418c3")
    for extra, code in [(b"", 0), (bytes.fromhex("8974240c"), 2),
                        (bytes.fromhex("e800200000"), 2)]:
        body = bytearray(prefix + bytes([0x77, 0]) + extra + bytes.fromhex("8b44240c488d1500000000486304824801d0ffe0"))
        base = len(body) + 4 * (5 + len(suffix))
        struct.pack_into("<i", body, len(body) - 13, base - len(body) + 9)
        body[len(prefix) + 1] = len(body) + 3 * (5 + len(suffix)) - len(prefix) - 2
        offsets = []
        for result in [23, 47, 91, 17]:
            offsets.append(len(body) - base)
            body.extend(b"\xb8" + struct.pack("<i", result) + suffix)
        body.extend(struct.pack("<iii", *offsets[:3]))
        fixture(xml, chunks=[(LOW, body.hex())], symbols=[(LOW, "choose")],
                script=["lo fu choose", "dec", "print C"])
        result = run(binary, "trial", xml, code=code)
        if code == 0 and ("case 2:" not in result or "default:" not in result):
            raise AssertionError(result)
    print("Guarded reload accepted, intervening store and call refused")
    # cmp edi,2 constrains only the low half of rdi. The mov edi,edi
    # zero-extension is necessary before the indexed 64-bit address.
    for narrow, result in [(b"\x89\xff", 0), (b"", 2)]:
        body = bytearray(bytes.fromhex("83ff027700") + narrow
                         + bytes.fromhex("488d1500000000486304ba4801d0ffe0"))
        body[4] = len(body) + 18 - 5
        struct.pack_into("<i", body, len(body) - 13, 33)
        for value in range(4):
            body.extend(b"\xb8" + struct.pack("<i", value + 20) + b"\xc3")
        body.extend(struct.pack("<iii", -24, -18, -12))
        fixture(xml, chunks=[(LOW, body.hex())], symbols=[(LOW, "narrow")],
                script=["lo fu narrow", "dec", "print C"])
        text = run(binary, "trial", xml, code=result)
        if result == 0 and "case 2:" not in text:
            raise AssertionError(text)
    print("Narrow table index accepted, unconstrained upper address bits refused")
    valid = b'counter "a1" %d\n\0'
    for raw, options, accept in [(valid, [], True), (valid[:-1], [], False),
                                 (b"%n\0", [], False), (b"%s\0", [], False),
                                 (b"%ld\0", [], False), (valid, ["option readonly off"], False)]:
        fixture(xml, chunks=[(LOW, "bf00600000be1100000031c0e8ef0f0000c3"), (0x6000, raw.hex())],
                symbols=[(LOW, "log_value"), (0x5000, "printf")],
                script=["parse line extern void printf(char *,...);",
                        "parse line extern void log_value(void);", "lo fu log_value",
                        *options, "dec", "print C"])
        text = run(binary, "trial", xml)
        if ("printf(" in text) != accept or accept and r'counter \"a1\" %d\n' not in text:
            raise AssertionError(text)
    print("Verified literal call accepted and five unsupported forms left unchanged")
    # A script comment and a quoted string can both resemble a printed call.
    # Neither is code, including when a later call binds that same spelling.
    spelling = "puts((const char *)data_6100)"
    note = f"volatile a1 17 {spelling}"
    code = "bf00600000e8f60f0000bf00610000e8ec0f0000c3"
    for param in ("", "msg"):
        fixture(xml, chunks=[(LOW, code), (0x6000, (spelling + "\0").encode().hex()),
                             (0x6100, b"Hi\0".hex())],
                symbols=[(LOW, "greet"), (0x5000, "puts")],
                script=[f"parse line extern void puts(char *{param});",
                        "parse line extern void greet(void);", "lo fu greet", "print C",
                        "comment instr r0x4000 " + note, "option integerformat hex", "print C"])
        text = run(binary, "trial", xml)
        if (text.count(f"/* {note} */") != 1 or text.count(f'puts("{spelling}");') != 2
                or text.count('puts("Hi");') != 2):
            raise AssertionError(text)
    print("Literal calls bind once and comments retain their original text across print options")
    # A counted sum, a store using the updated counter, and a three-way choice.
    cases = [
        ("sum", "31c031c9eb0401c8ffc139f97cf8c3", "for (", -10),
        ("choice", "83ff057507b80b000000eb1183ff097507b813000000eb05b821000000c3", "else if (", -100),
    ]
    for name, raw, fragment, start in cases:
        path = work / (name + ".xml")
        fixture(path, chunks=[(LOW, raw)], symbols=[(LOW, name)],
                script=["lo fu " + name, "dec", "print C"])
        compare(work, path, binary, name, "x", start=start, count=1000, expected=(fragment,))
    fixture(xml, chunks=[(LOW, "31c031c9eb06ffc1890e01c839f97cf6c3")], symbols=[(LOW, "observed")],
            script=["lo fu observed", "dec", "print C"])
    observed = run(binary, "trial", xml)
    if "while (" not in observed or "for (" in observed:
        raise AssertionError(observed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--fixtures", type=Path, default=DEFAULT)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="native-flow-") as tmp:
        synthetic(Path(tmp), args.binary.resolve())
        installed(Path(tmp), args.binary.resolve(), args.fixtures)
        if args.baseline:
            old = passed(Path(tmp), args.baseline.resolve(), args.fixtures)
            new = passed(Path(tmp), args.binary.resolve(), args.fixtures)
            print(f"Native matches {len(old)} to {len(new)}, gained {len(new-old)}, lost {len(old-new)}")
            if old - new:
                raise AssertionError(sorted(old - new))
