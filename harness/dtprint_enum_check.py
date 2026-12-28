"""Exercise enum, string and floating-point translation with Ghidra's compiler samples."""
import argparse
import ctypes
import json
import math
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET


def trial(binary, path):
    return subprocess.run([binary, "datatest", "trial", path], check=True,
                          capture_output=True, text=True, timeout=30).stdout


def check(binary, path, text, tmp):
    listing = tmp / "trial.c"
    listing.write_text(text)
    result = subprocess.run([binary, "datatest", "check", path, listing],
                            check=True, capture_output=True, text=True, timeout=30)
    report = json.loads(result.stdout)
    n = len(ET.parse(path).findall("stringmatch"))
    assert report["passed"] == n and n and all(x["status"] == "pass" for x in report["checks"])
    return n


def relocated(path, dest, delta):
    root = ET.parse(path)
    for item in root.find("binaryimage"):
        item.set("offset", hex(int(item.get("offset"), 0) + delta))
    for cmd in root.findall("script/com"):
        cmd.text = re.sub(r"r0x([0-9a-fA-F]+)", lambda m: "r" + hex(int(m[1], 16) + delta), cmd.text)
    root.write(dest)
    return root


def compiled_enums(text, values, tmp):
    # These two external effects are the fixture's initializer and event.
    # Rebind exactly those calls, then keep both arms and every return.
    source, seeds = re.subn(r"\(\(void \(\*\)\(uint64_t\)\)0x142000u\)", "seed", text)
    source, events = re.subn(
        r"\(\(uint64_t \(\*\)\(uint64_t(?:, uint64_t)*\)\)0x142008u\)", "event", source)
    assert (seeds, events) == (2, 5), (seeds, events, text)
    source = source.replace("Stack_18.statusWord._4_4_", "((uint32_t)(Stack_18.statusWord >> 32))")
    functions = ["getStackenumlow", "getStackenumhigh", "getPtrenumlow",
                 "getPtrenumhigh", "getPtrenumequal"]
    allowed = set("void record Stack_18 statusWord reader readerhigh readerequal uint64_t "
                  "uint32_t a2 a3 a4 a5 a6 seed event if else return".split()) | set(functions)
    assert all(re.fullmatch(r"(LOWER|UPPER)_[A-Fa-f0-9]+", k) for k in values)
    allowed.update(values)
    assert re.fullmatch(r"[\w\s.,(){};!=+\-*&|<>]+", source, re.ASCII)
    assert "(*" not in source
    names = set(re.findall(r"\b[A-Za-z_]\w*", source))
    assert all(re.fullmatch(r"v\d+", name) for name in names - allowed), (names - allowed, source)
    # Negative controls reverse the predicate without also swapping the arms.
    inverted, n = re.subn(r"==|!=", lambda m: "!=" if m[0] == "==" else "==", source)
    assert n == 5
    for name in functions:
        inverted = inverted.replace(name, "broken_" + name)
    code = tmp / "enum.c"
    dylib = tmp / "enum.dylib"
    preamble = """#include <stdint.h>
typedef struct { int32_t a, b; uint64_t statusWord; } record;
static uint64_t word, seen;
static unsigned initializers, events;
static void seed(uint64_t addr) {
    ((record *)(uintptr_t)addr)->statusWord = word;
    ++initializers;
}
static void event(uint64_t tag, ...) {
    ++events;
    seen = tag;
}
"""
    preamble += "".join(f"#define {name} UINT64_C({v})\n" for name, v in values.items())
    runner = """
uint64_t observe(unsigned which, uint64_t flags) {
    record r = {0, 0, flags};
    word = flags;
    seen = UINT64_MAX;
    initializers = events = 0;
    switch (which) {
"""
    for k, name in enumerate(functions):
        args = "" if k < 2 else "&r, 11, 12, 13, 14, 15"
        runner += f"case {k}: {name}({args}); break;\n"
        runner += f"case {k+5}: broken_{name}({args}); break;\n"
    runner += """
    }
    if (initializers != ((which % 5) < 2) || events > 1 || r.statusWord != flags)
        return UINT64_MAX - 1;
    return events ? seen : UINT64_MAX;
}
"""
    code.write_text(preamble + source + inverted + runner)
    subprocess.run(["clang", "-std=c11", "-O1", "-shared", str(code), "-o", str(dylib)],
                   check=True, timeout=30)
    observe = ctypes.CDLL(str(dylib)).observe
    observe.argtypes = [ctypes.c_uint, ctypes.c_uint64]
    observe.restype = ctypes.c_uint64
    return observe


def enum_checks(binary, fixture, tmp):
    original = trial(binary, fixture)
    n = check(binary, fixture, original, tmp)
    path = tmp / "other.xml"
    root = relocated(fixture, path, 0x41000)
    changes = {"FLAG_": "LOWER_", "HIGH_": "UPPER_", "flagfield": "statusWord",
               "enumstruct": "record", "flags": "modeBits", "ptr": "reader"}
    for item in root.findall("binaryimage/symbol"):
        name = item.get("name")
        changes[name] = "get" + name.capitalize()
        item.set("name", changes[name])
    for command in root.findall("script/com"):
        for old in sorted(changes, key=len, reverse=True):
            command.text = command.text.replace(old, changes[old])
    root.write(path)
    changed = trial(binary, path)
    assert "statusWord" in changed and "LOWER_" in changed and "UPPER_" in changed
    values = {k: int(v, 0) for k, v in re.findall(
        r"(\w+)\s*=\s*(0x[\da-fA-F]+|\d+)", root.find("script/com").text)}
    observe = compiled_enums(changed, values, tmp)
    masks = [0x41, 0x300 << 32, 0x2c, 0x1357 << 32, 0x100800]
    tags = [0, 0, 2, 3, 6]
    rng = random.Random(98765)
    samples = [0, 2**64 - 1] + masks + [1 << i for i in range(64)]
    samples += [rng.getrandbits(64) for _ in range(10000)]
    skipped = 2**64 - 1
    for j, (mask, tag) in enumerate(zip(masks, tags)):
        assert observe(j + 5, 0) == tag, (j, "negative control")
        for x in samples:
            emit = x == mask if j == 4 else bool(x & mask)
            expected = tag if emit else skipped
            observed = observe(j, x)
            assert observed == expected, (j, x, observed, expected)
    declaration = root.find("script/com")
    saved = declaration.text
    for invalid in [saved.replace("LOWER_1=1", "LOWER_1=2"),
                    saved.replace("LOWER_1=1", "LOWER_1=1+0")]:
        assert invalid != saved
        declaration.text = invalid
        root.write(path)
        rejected = trial(binary, path)
        assert "LOWER_" not in rejected and "UPPER_" not in rejected, rejected
    declaration.text = saved
    script = root.find("script")
    script.remove(declaration)
    script.append(declaration)
    root.write(path)
    assert "LOWER_" not in trial(binary, path)
    print(f"{n} enum checks, {len(samples) * len(masks)} compiled branch outcomes, 5 polarity controls, "
          "renamed and relocated declarations, duplicate, unsupported and late declarations passed")


def float_checks(binary, fixture, tmp):
    original = trial(binary, fixture)
    n = check(binary, fixture, original, tmp)
    path = tmp / "constants.xml"
    root = relocated(fixture, path, 0x25000)
    commands = root.findall("script/com")
    for command in commands:
        command.text = command.text.replace("floatv", "gain").replace("double", "scale")
    chunk = root.findall("binaryimage/bytechunk")[1]
    constants = bytearray.fromhex(chunk.text)
    # Preserve code, move all addresses together and vary only the input
    # data. Test signed zero, subnormal values, adjacent floats and extremes.
    rng = random.Random(54321)
    cases = 0
    for round_no in range(20):
        expect = {}
        for width, base, name, fmt, exponent in [(4, 0, "gain", "f", 8), (8, 28, "scale", "d", 11)]:
            sign = 1 << (8 * width - 1)
            infinity = sign - (sign >> exponent)
            values = [sign, 1, infinity - 1, sign | 1, infinity | sign]
            for j, slot in enumerate((1, 2, 3, 4, 7)):
                value = values[j] if round_no == 0 else rng.randrange(infinity) | (sign if j & 1 else 0)
                off = base + (5 if slot == 7 else slot - 1) * width
                raw = value.to_bytes(width, "little")
                constants[off:off+width] = raw
                expect[name + str(slot)] = fmt, raw
        chunk.text = constants.hex()
        root.write(path)
        text = trial(binary, path)
        numbers = dict(re.findall(r"^ +(\w+) = ([^;]+);", text, re.M))
        for name, (fmt, raw) in expect.items():
            assert name in numbers, (name, text)
            number = float(numbers[name])
            assert not math.isnan(number) and struct.pack("<" + fmt, number) == raw, (name, numbers[name])
            cases += 1
    before = commands[0].text
    commands[0].text = commands[1].text.replace("gain2", "gain1")
    root.write(path)
    assert "gain1 =" not in trial(binary, path)
    commands[0].text = before.replace("float4", "float8")
    commands[1].text = "option readonly on"
    root.write(path)
    assert "gain1 =" not in trial(binary, path)
    print(f"{n} float checks, {cases} bitwise round trips, overlap and width guards passed")


def f32(x):
    return ctypes.c_float(x).value


def scalar_checks(binary, folder, tmp):
    cast = trial(binary, folder / "floatcast.xml")
    conv = trial(binary, folder / "floatconv.xml")
    n = check(binary, folder / "floatcast.xml", cast, tmp)
    # These are the two fixed, pure scalar samples. Compile the rendered
    # arithmetic only. Raw native bytes and unbound calls are never executed.
    source = cast + conv
    if not re.fullmatch(r"[\w\s.,(){};!=+\-*/<>]+", source, re.ASCII):
        raise AssertionError(source)
    allowed = set("float4 float8 uint64_t uint32_t int4 int8 prec_conditions prec_comparison "
                  "rand_calc rand_ulong ulconv_win return if else ABS a b c d cond1 cond2 "
                  "fval lval llval a1 a2 a3 fVar1 fVar2 fVar3".split())
    names = set(re.findall(r"\b[A-Za-z_]\w*", source))
    if not names <= allowed:
        raise AssertionError((names - allowed, source))
    code = tmp / "scalar.c"
    dylib = tmp / "scalar.dylib"
    code.write_text("#include <stdint.h>\n#include <math.h>\n"
                    "typedef float float4;\ntypedef double float8;\n"
                    "typedef int32_t int4;\ntypedef int64_t int8;\n"
                    "#define ABS(x) fabs(x)\n" + source)
    subprocess.run(["clang", "-std=c11", "-fno-fast-math", "-ffp-contract=off", "-O1",
                    "-shared", str(code), "-o", str(dylib)], check=True, timeout=30)
    lib = ctypes.CDLL(str(dylib))
    u32, u64 = ctypes.c_uint32, ctypes.c_uint64
    for function, args, result in [
        (lib.prec_conditions, [ctypes.c_float, ctypes.c_float, u32, u32], ctypes.c_float),
        (lib.prec_comparison, [ctypes.c_float, ctypes.c_float, u32, u32], u64),
        (lib.rand_calc, [u32], ctypes.c_float),
        (lib.rand_ulong, [u64], ctypes.c_double),
        (lib.ulconv_win, [u64] * 4, ctypes.c_double),
    ]:
        function.argtypes = args
        function.restype = result
    # Confirm the two spellings can differ, then test the emitted one.
    assert f32(5 * f32(-0.001)) != f32(5 * -0.001)
    assert lib.rand_calc(21) == f32(5 * f32(-0.001))
    rng = random.Random(76543)
    values = [0., -0., math.inf, -math.inf, math.nan, 1., -1., 2., -2.]
    edges = [(x, y) for x in values for y in values]
    def arbitrary():
        return struct.unpack("<f", rng.getrandbits(32).to_bytes(4, "little"))[0]
    count = 0
    for k in range(10000):
        x, y = edges[k] if k < len(edges) else (arbitrary(), arbitrary())
        left, right = 10 if k & 1 else 0, 10 if k & 2 else 0
        a = 1.1234567812345 if left else x
        b = 1.12345678 if right else y
        want = f32(a - b)
        got = lib.prec_conditions(x, y, left, right)
        assert (math.isnan(want) and math.isnan(got)) or struct.pack("<f", got) == struct.pack("<f", want)
        c = 9.8765432198765 if left else x
        d = 9.87654321 if left and right else y
        assert lib.prec_comparison(x, y, left * 2, right * 2) == int(-c < abs(d))
        integer = k if k < 32 else rng.getrandbits(64)
        signed = ctypes.c_int32(integer - 16).value
        unsigned = u64(integer - 16).value
        assert lib.rand_calc(integer) == f32(f32(signed) * f32(-0.001))
        assert lib.rand_ulong(integer) == float(unsigned) * -0.001
        assert lib.ulconv_win(0, 1, 2, integer) == float(unsigned) * -0.001
        count += 5
    print(f"{n} cast checks and {count} compiled arithmetic results passed, including the binary32 suffix witness")


def compiled_strings(source, tmp):
    # Compile only the regression samples, with local receivers. Two writes
    # omit a terminator, so receivers check explicit byte counts.
    scrubbed = re.sub(r'(?:L|u)?"(?:[^"\\\n]|\\[nt])*"', '""', source)
    assert re.fullmatch(r'[\w\s.,(){};!=+\-*&<>"\[\]]+', scrubbed, re.ASCII)
    allowed = set("""void char uint32_t uint64_t int32_t int4 int8 wchar_t stringstruct
        nullbetween twomessages utf32message stringInStruct alterString conditionalString
        globalString fillin fillin_edit overlap fillin_wide negative_ptr customPrint
        customPrintWide receiveStruct builtin_strncpy builtin_wcsncpy builtin_memcpy
        a b warning a1 a2 param_1 globstring mystring mywide ptr extra pos negptr val wval
        if else return""".split())
    for name in set(re.findall(r"\b[A-Za-z_]\w*", scrubbed)) - allowed:
        assert re.fullmatch(r"(ac|aw|s)Stack_[a-f0-9]+", name), (name, source)
    code = tmp / "strings.c"
    runner = tmp / "strings"
    code.write_text(r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#define builtin_strncpy strncpy
#define builtin_wcsncpy wcsncpy
#define builtin_memcpy memcpy
typedef int32_t int4;
typedef int64_t int8;
typedef struct { char *val; int4 len; } mystring;
typedef struct { uint16_t *wval; int4 len; } mywide;
typedef struct { int4 a, b; char warning[32]; int4 c; } stringstruct;
static char globstring[32];
static const char *expected[2];
static size_t lengths[2];
static int calls;
static void customPrint(char *s) {
    assert(calls < 2 && lengths[calls] && !memcmp(s, expected[calls], lengths[calls]));
    ++calls;
}
static void customPrintWide(wchar_t *s) {
    assert(!memcmp(s, L"HELLO WORLD", sizeof L"HELLO WORLD"));
    ++calls;
}
static void receiveStruct(stringstruct *s) {
    assert(s->a == -2 && s->b == 42 && !memcmp(s->warning, "one two THREE!", 15));
    ++calls;
}
""" + source + r"""
int main(void) {
    _Static_assert(sizeof(wchar_t) == 4 && sizeof(u"warning!") == 18, "target widths");
    assert(memcmp(L"warning!", u"warning!", 16));
    expected[0] = "hello world"; expected[1] = "goodbye all";
    lengths[0] = 12; lengths[1] = 11;
    nullbetween(); assert(calls == 2);
    calls = 0; expected[0] = "hello whirl"; expected[1] = "whirled peas"; lengths[1] = 13;
    twomessages(); assert(calls == 2);
    calls = 0; utf32message(); assert(calls == 1);
    calls = 0; stringInStruct(UINT32_MAX - 1, 42); assert(calls == 1);
    char edited[] = "sleeping dog lies";
    expected[0] = "sleeping dog lies"; expected[1] = edited;
    lengths[0] = lengths[1] = sizeof edited;
    for (unsigned i = 0; i < 256; ++i) {
        edited[9] = (char)i;
        calls = 0; alterString(0x100 + i); assert(calls == 2);
    }
    lengths[1] = 0;
    for (int i = 0; i < 2; ++i) {
        calls = 0; expected[0] = i ? "Message: POSITIVE\t" : "Message: ZERO\n";
        lengths[0] = strlen(expected[0]) + 1;
        conditionalString(i); assert(calls == 1);
        memset(globstring, 0x55, sizeof globstring);
        uint64_t result = globalString(100+i);
        assert(result == (i ? 0x6465u : 0xa3c264696c6176ull));
        char want[32]; memset(want, 0x55, sizeof want);
        memcpy(want, i ? "Range exceeded" : "valid\xc2\xa3", i ? 15 : 8);
        assert(!memcmp(want, globstring, sizeof want));
    }
    char buf[96], want[96];
    mystring m = {buf + 32, 17};
    for (int pos = -12; pos <= 24; ++pos) {
        for (int extra = 2; extra <= 5; ++extra) {
            memset(buf, 0x55, sizeof buf); memcpy(want, buf, sizeof buf);
            memcpy(want + 32, "The number is XXXXXX\n", 22);
            if (extra == 3) memcpy(want + 32 + pos + 14, "THREE", 5);
            if (extra == 4) memcpy(want + 32 + pos + 15, "FOUR", 4);
            fillin_edit(&m, extra, pos);
            assert(!memcmp(want, buf, sizeof buf) && m.val == buf + 32 && m.len == 17);
        }
    }
    memset(buf, 0x55, sizeof buf); memcpy(want, buf, sizeof buf);
    fillin(&m); memcpy(want + 32, "Message: ", 9); assert(!memcmp(want, buf, sizeof buf));
    overlap(&m); memcpy(want + 32, "ELEVENTWELVE", 12); assert(!memcmp(want, buf, sizeof buf));
    negative_ptr(m.val); memcpy(want + 25, "NEGATIVE", 8); assert(!memcmp(want, buf, sizeof buf));
    uint16_t wide[10]; memset(wide, 0x55, sizeof wide);
    mywide w = {wide + 1, 18};
    fillin_wide(&w);
    assert(wide[0] == 0x5555 && wide[9] == 0x5555 && !memcmp(wide + 1, u"warning!", 16));
    return 0;
}
""")
    subprocess.run(["clang", "-std=c11", "-O1", "-Wall", "-Werror", code, "-o", runner],
                   check=True, timeout=30)
    subprocess.run([runner], check=True, timeout=10)


def string_checks(binary, folder, tmp):
    stack, heap = folder / "stackstring.xml", folder / "heapstring.xml"
    local, pointed = trial(binary, stack), trial(binary, heap)
    n = check(binary, stack, local, tmp)
    # The XML uses an L literal for a two-byte copy. A C11 u literal
    # preserves the original bytes where wchar_t is four bytes wide.
    listing = tmp / "heap.c"
    listing.write_text(pointed)
    result = subprocess.run([binary, "datatest", "check", heap, listing],
                            text=True, capture_output=True, timeout=30)
    report = json.loads(result.stdout)
    assert report["passed"] == 6 and [c["name"] for c in report["checks"]
                                      if c["status"] != "pass"] == ["Heap string #6"]
    assert 'u"warning!"' in pointed
    compiled_strings(local + pointed, tmp)
    path = tmp / "strings.xml"
    root = relocated(heap, path, 0x33000)
    for command in root.findall("script/com"):
        command.text = command.text.replace("mystring", "container").replace("*val;", "*message;")
        command.text = command.text.replace("*ptr", "*owner").replace("int8 pos", "int8 index")
    root.write(path)
    renamed = trial(binary, path)
    assert "owner->message + index" in renamed and "ptr->val" not in renamed
    record = root.findall("script/com")[1]
    original = record.text
    for replacement in ("wchar2 *message;", "char message[8];", "int8 pad; char *message;"):
        record.text = original.replace("char *message;", replacement)
        root.write(path)
        assert "owner->message" not in trial(binary, path)
    root = relocated(stack, path, 0x28000)
    mapping = next(c for c in root.findall("script/com") if "globstring" in c.text)
    mapping.text = mapping.text.replace("globstring[32]", "title[32]")
    root.write(path)
    assert 'builtin_strncpy(title,"Range exceeded"' in trial(binary, path)
    mapping.text = mapping.text.replace("title[32]", "title[14]")
    root.write(path)
    assert "builtin_strncpy(title," not in trial(binary, path)
    print(f"{n + report['passed']} string checks, 12 compiled functions, 256 byte edits, "
          "148 indexed copies, relocation, type and range guards passed. UTF-16 spelling differs.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sang-enum-") as tmp:
        binary = args.sang.resolve()
        enum_checks(binary, args.fixtures / "enum.xml", Path(tmp))
        float_checks(binary, args.fixtures / "floatprint.xml", Path(tmp))
        scalar_checks(binary, args.fixtures, Path(tmp))
        string_checks(binary, args.fixtures, Path(tmp))


if __name__ == "__main__":
    main()
