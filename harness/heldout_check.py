"""Freeze and measure C round trips and Mach-O function discovery on released sources."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "build/parallel/bench"
LLVM = Path("/opt/homebrew/opt/llvm/bin")
CLANG = LLVM / "clang"
GHIDRA = Path("/Applications/ghidra_12.0.3")
JAVA = Path("/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home")
BW_HASH = "dbfaee66f2c78f62881ff2301f2fe561bf1f4812a3550d8ffbe480a3941c1b14"
ARCHES = ("arm64", "x86_64")
OPTS = ("O0", "O1", "O2", "Os")
CGLM_FILES = ("vec2", "vec3", "vec4", "mat2", "mat3", "mat4")
SEEDS = (338152897, 737789201, 1808513951, 3318275737)
TRIALS = 24
SOURCES = {
    "cglm": ("recp/cglm", "v0.9.6", "cglm-0.9.6",
             "be5e7d384561eb0fca59724a92b7fb44bf03e588a7eae5123a7d796002928184"),
    "raylib": ("raysan5/raylib", "5.5", "raylib-5.5",
               "aea98ecf5bc5c5e0b789a76de0083a21a70457050ea4cc2aec7566935f5e258e"),
    "zlib": ("madler/zlib", "v1.3.1", "zlib-1.3.1",
             "17e88863f3600672ab49182f217281b6fc4d3c762bde361935e436a95214d05c"),
}

EXPORT = r"""
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangVariableToken;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.pcode.PcodeOp;
import java.util.ArrayList;
import java.util.TreeSet;
import ghidra.app.script.GhidraScript;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.PrintWriter;

public class BenchExport extends GhidraScript {
    private String type(DataType dt) {
        if (dt == null) return "";
        if (dt instanceof Pointer) return type(((Pointer)dt).getDataType()) + " *";
        if (dt instanceof Array) {
            var a = (Array)dt;
            return type(a.getDataType()) + "[" + a.getNumElements() + "]";
        }
        return dt.getName().replace('\t', ' ').replace('\n', ' ');
    }

    private boolean memory(Address a) {
        return a != null && a.isMemoryAddress() && currentProgram.getMemory().contains(a);
    }

    private void metadata(ghidra.app.decompiler.DecompileResults result, Path out, long base)
            throws Exception {
        var high = result.getHighFunction();
        if (high == null) return;
        var rows = new TreeSet<String>();
        var symbols = high.getGlobalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            var sym = symbols.next();
            var storage = sym.getStorage();
            if (storage == null) continue;
            var address = storage.getMinAddress();
            if (memory(address)) {
                rows.add(String.format("global\t%s\t%x\t%d\t%s", sym.getName(),
                    address.getOffset() - base, sym.getSize(), type(sym.getDataType())));
            }
        }
        var nodes = new ArrayList<ClangNode>();
        result.getCCodeMarkup().flatten(nodes);
        for (ClangNode node : nodes) {
            if (!(node instanceof ClangVariableToken)) continue;
            var token = (ClangVariableToken)node;
            var vn = token.getVarnode();
            if (vn == null || !memory(vn.getAddress())) continue;
            var addr = vn.getAddress();
            var var = vn.getHigh();
            rows.add(String.format("token\t%s\t%x\t%d\t%s", token.getText(),
                addr.getOffset() - base, vn.getSize(), type(var == null ? null : var.getDataType())));
        }
        var memoryNodes = high.getVarnodes(currentProgram.getAddressFactory().getDefaultAddressSpace());
        while (memoryNodes.hasNext()) {
            var vn = memoryNodes.next();
            if (!memory(vn.getAddress()) || vn.getSize() <= 0) continue;
            var highVar = vn.getHigh();
            rows.add(String.format("storage\t-\t%x\t%d\t%s", vn.getOffset() - base,
                vn.getSize(), type(highVar == null ? null : highVar.getDataType())));
        }
        var ops = high.getPcodeOps();
        while (ops.hasNext()) {
            var op = ops.next();
            if (op.getOpcode() != PcodeOp.CALL) continue;
            var address = op.getInput(0).getAddress();
            if (!memory(address)) continue;
            var f = currentProgram.getFunctionManager().getFunctionAt(address);
            if (f == null || f.isThunk()) continue;
            rows.add(String.format("call\t%s\t%x\t%d\t%s", f.getName(), address.getOffset() - base,
                op.getNumInputs() - 1, f.getSignature().getPrototypeString()));
        }
        Files.write(out, rows);
    }
    @Override public void run() throws Exception {
        var args = getScriptArgs();
        Path directory = Path.of(args[0]).resolve(currentProgram.getName());
        Files.createDirectories(directory);
        var functions = currentProgram.getFunctionManager();
        var text = currentProgram.getMemory().getBlock("__text");
        if (text == null) throw new IllegalStateException("Missing __text");
        long base = text.getStart().getOffset();
        try (var out = new PrintWriter(directory.resolve("starts.tsv").toFile())) {
            for (var f : functions.getFunctions(true)) {
                if (text.contains(f.getEntryPoint())) {
                    out.printf("%x\t%s%n", f.getEntryPoint().getOffset() - base, f.getName());
                }
            }
        }
        if (args.length == 1 || currentProgram.getName().equals("stripped.dylib")) return;
        var decomp = new DecompInterface();
        try (var status = new PrintWriter(directory.resolve("status.tsv").toFile())) {
            if (!decomp.openProgram(currentProgram)) {
                throw new IllegalStateException(decomp.getLastMessage());
            }
            for (String row : Files.readAllLines(Path.of(args[1]))) {
                var fields = row.split("\t");
                long offset = Long.parseUnsignedLong(fields[0], 16);
                var entry = text.getStart().add(offset);
                var fn = functions.getFunctionAt(entry);
                if (fn == null) {
                    status.printf("%s\tmissing function%n", fields[1]);
                    continue;
                }
                Path output = directory.resolve(fields[1] + ".c");
                Files.deleteIfExists(output);
                var result = decomp.decompileFunction(fn, 8, monitor);
                if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    Files.writeString(output, result.getDecompiledFunction().getC());
                    if (args.length > 2) metadata(result, directory.resolve(fields[1] + ".symbols.tsv"), base);
                }
                String problem = result.getErrorMessage();
                status.printf("%s\t%s\t%s%n", fields[1], result.decompileCompleted() ? "ok" : "refused",
                    problem == null ? "" : problem.replace('\n', ' ').replace('\t', ' '));
            }
        } finally {
            decomp.dispose();
        }
    }
}
"""

SCALARS = {"int", "bool", "float", "double", "size_t", "uint32_t", "uLong", "z_off_t", "z_off64_t"}
VECTORS = {"vec2", "vec3", "vec4", "versor", "mat2", "mat3", "mat4"}
STRUCTS = {"Vector2", "Vector3", "Vector4", "Quaternion", "Matrix", "float3", "float16"}


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def execute(command, log=None, *, env=None, seconds=90, check=True, input_data=None):
    command = list(map(str, command))
    with subprocess.Popen(command, stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                          start_new_session=True) as proc:
        try:
            out, err = proc.communicate(input_data, timeout=seconds)
            status = proc.returncode
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            out, err = proc.communicate()
            status = "timeout"
    result = dict(command=command, status=status, stdout=out, stderr=err)
    if log:
        dump(log, result)
    if check and result["status"] != 0:
        raise RuntimeError(f"{command} failed ({result['status']}): {result['stderr'][-1500:]}")
    return result


def source_files(folder):
    return folder / "source"


def fetch(folder):
    src = source_files(folder)
    src.mkdir(parents=True, exist_ok=True)
    for name, (project, tag, prefix, expected) in SOURCES.items():
        archive = src / f"{name}.tar.gz"
        if not archive.exists():
            url = f"https://codeload.github.com/{project}/tar.gz/refs/tags/{tag}"
            with urllib.request.urlopen(url, timeout=60) as response:
                archive.write_bytes(response.read())
        if digest(archive) != expected:
            raise ValueError(f"Upstream archive changed: {archive}")
        with tarfile.open(archive) as tar:
            if name == "raylib":
                members = (tar.getmember(f"{prefix}/{path}") for path in ("src/raymath.h", "LICENSE"))
            else:
                members = tar.getmembers()
            tar.extractall(src, members=members, filter="data")


def select(folder):
    src = source_files(folder)
    matches = []
    cglm = [src / f"cglm-0.9.6/src/{stem}.c" for stem in CGLM_FILES]
    raymath = [src / "raylib-5.5/src/raymath.h"]
    for project, paths, macro in (("cglm", cglm, "CGLM_EXPORT"), ("raylib", raymath, "RMAPI")):
        for path in paths:
            content = path.read_text()
            pattern = rf"^{macro}\s+([\w ]+?)\s+(\w+)\s*\(([^)]*)\)\s*\{{"
            for match in re.finditer(pattern, content, re.M):
                ret, name, args = match.groups()
                params = []
                if args != "void":
                    for expression in args.split(","):
                        expression = expression.strip().replace("__restrict ", "")
                        arg = re.fullmatch(r"(.+?)(\w+)(\[\])?", expression)
                        kind = arg[1].strip().removeprefix("const ") + ("[]" if arg[3] else "")
                        params.append([kind, arg[2]])
                matches.append(dict(name=name, ret=ret, params=params, project=project,
                                    file=str(path.relative_to(src)), line=content.count("\n", 0, match.start()) + 1))
    checksums = [
        ("adler32", "adler32", "uLong state,bytes pointer,uint32_t length"),
        ("adler32_z", "adler32", "uLong state,bytes pointer,size_t length"),
        ("adler32_combine", "adler32", "uLong state,uLong second,z_off_t length"),
        ("adler32_combine64", "adler32", "uLong state,uLong second,z_off64_t length"),
        ("crc32", "crc32", "uLong state,bytes pointer,uint32_t length"),
        ("crc32_z", "crc32", "uLong state,bytes pointer,size_t length"),
        ("crc32_combine", "crc32", "uLong state,uLong second,z_off_t length"),
        ("crc32_combine64", "crc32", "uLong state,uLong second,z_off64_t length"),
        ("crc32_combine_gen", "crc32", "z_off_t length"),
        ("crc32_combine_gen64", "crc32", "z_off64_t length"),
        ("crc32_combine_op", "crc32", "uLong state,uLong second,uLong op"),
    ]
    for name, stem, params in checksums:
        file = f"zlib-1.3.1/{stem}.c"
        content = (src / file).read_text()
        occurrence = re.search(rf"^(?:uLong|unsigned long) ZEXPORT {name}\(", content, re.M)
        matches.append(dict(name=name, ret="uLong", params=[p.split() for p in params.split(",")],
                            project="zlib", file=file, line=content.count("\n", 0, occurrence.start()) + 1))
    assert len(matches) == len({r["name"] for r in matches}) >= 300
    return dict(architectures=ARCHES, optimizations=OPTS, seeds=SEEDS, trials=TRIALS,
                sources=SOURCES, functions=sorted(matches, key=lambda row: (row["project"], row["name"])))



ORDINARY_SOURCES = {
    "musl": ("https://musl.libc.org/releases/musl-1.2.5.tar.gz", "musl-1.2.5",
             "a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4"),
    "lz4": ("https://codeload.github.com/lz4/lz4/tar.gz/refs/tags/v1.10.0", "lz4-1.10.0",
            "537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b"),
    "xxhash": ("https://codeload.github.com/Cyan4973/xxHash/tar.gz/refs/tags/v0.8.3", "xxHash-0.8.3",
               "aae608dfe8213dfd05d909a57718ef82f30722c392344583d3f39050c7f29a80"),
    "utf8": ("https://codeload.github.com/sheredom/utf8.h/tar.gz/7b5bb1c6da23e990769c81c55d90a7ee6a42cedc",
             "utf8.h-7b5bb1c6da23e990769c81c55d90a7ee6a42cedc",
             "f69f4759eaae0489c452a8e6495719b54a82c5e0830d24bbffaf275a6a731179"),
    "jsmn": ("https://codeload.github.com/zserge/jsmn/tar.gz/refs/tags/v1.1.0", "jsmn-1.1.0",
             "5f0913a10657fe7ec8d5794ccf00a01000e3e1f2f1e1f143c34a0f7b47edcb38"),
}

ORD_HEADER = """
#include <ctype.h>
#include <wchar.h>
#include <wctype.h>
#include <locale.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#define JSMN_HEADER
#include "jsmn.h"
#define XXH_STATIC_LINKING_ONLY
#include "xxhash.h"
#include "lz4.h"
#include "lz4hc.h"
typedef char utf8_int8_t;
typedef int32_t utf8_int32_t;
typedef int (*bench_compare)(const void *,const void *);
"""

ORD_DOMAIN = r"""
static void *original_handle;
static char *next_char;
static wchar_t *next_wide;
static int len_slot;
static unsigned char sort_key;
static jsmn_parser *parser;
static int amount;
static int compressed;
static int cmp_byte(const void *a, const void *b) {
    return (int)*(const unsigned char *)a - (int)*(const unsigned char *)b;
}
static int text_digit(unsigned trial) { return '0' + trial % 10; }
static int codepoint(unsigned t) {
    static const int points[] = {0, 'a', 'B', '7', ' ', 0x00e9, 0x00c9, 0x03bb, 0x4e2d, 0x1f600};
    return points[t % (sizeof points / sizeof points[0])];
}
static uint64_t pointer_value(const void *p) {
    if (!p) return 0;
    uintptr_t address = (uintptr_t)p, base = (uintptr_t)&bank;
    return address >= base && address - base < sizeof bank ? address - base + 1 : UINT64_MAX;
}
static void prepare_ordinary(unsigned trial, int mode) {
    amount = 17 + (int)(number() % 111);
    len_slot = amount;
    switch (mode) {
    case 2: case 3: case 4: {
        static const char *const strings[] = {
            "Alpha beta:7,, tail", "abababa", "", "42", "  -217", "  +0",
            "aBc|ABC|abc", "zap-zoo", "\xC3\xA9" "clair \xCE\xBB"
        };
        const char *s = strings[trial % 9], *t = strings[(trial + 3) % 9];
        if (mode == 4 && !*s) s = "a";
        if (mode == 3) {
            wchar_t *a = (wchar_t *)bank[0], *b = (wchar_t *)bank[1];
            for (size_t j = 0; j <= strlen(s); ++j) a[j] = (unsigned char)s[j];
            for (size_t j = 0; j <= strlen(t); ++j) b[j] = (unsigned char)t[j];
            next_wide = a;
        } else {
            strcpy((char *)bank[0], s);
            strcpy((char *)bank[1], t);
            next_char = (char *)bank[0];
        }
        break;
    }
    case 6: {
        typedef int (*compressor)(const char *, char *, int, int);
        compressor fn = (compressor)dlsym(original_handle, "LZ4_compress_default");
        if (!fn) exit(71);
        compressed = fn((const char *)bank[3], (char *)bank[0], amount, 512);
        if (compressed <= 0) exit(72);
        if (trial % 7 == 0) compressed /= 2;
        break;
    }
    case 8: {
        static const char *const json[] = {"{}", "[1,true,{\"x\":null}]", "{\"k\":\"\\u0100\"}",
                                            "{\"broken\":", "42", "[[[]]]", "null"};
        strcpy((char *)bank[0], json[trial % 7]);
        parser = (jsmn_parser *)bank[2];
        parser->pos = 0; parser->toknext = 0; parser->toksuper = -1;
        break;
    }
    case 9:
        for (int j = 0; j < amount; ++j) bank[1][j] = (unsigned char)(2*j);
        sort_key = (unsigned char)(trial * 3u);
        break;
    }
}
"""


def ordinary_manifest():
    rows = []
    def add(project, file, names, ret, args, mode, actual=None):
        for name in names.split():
            rows.append(dict(name=("musl_" + name if project == "musl" else name), upstream_name=name,
                             symbol=actual or name, project=project, file=file.format(name=name), ret=ret,
                             args=args.split("|") if args else [], mode=mode))
    def musl(names, ret, args, mode=2, file="src/string/{name}.c", actual=None):
        add("musl", file, names, ret, args, mode, actual)
    text, other = "(char *)bank[0]", "(char *)bank[1]"
    wide, wide_other = "(wchar_t *)bank[0]", "(wchar_t *)bank[1]"
    pair, wpair = f"{text}|{other}", f"{wide}|{wide_other}"
    ctype = "src/ctype/{name}.c"
    musl("isalnum isalpha isascii isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit toascii tolower toupper",
         "int", "(int)(number()%256)", file=ctype)
    musl("iswalnum iswalpha iswblank iswcntrl iswdigit iswgraph iswlower iswprint iswpunct iswspace iswupper iswxdigit wcwidth",
         "int", "codepoint(trial)", mode=3, file=ctype)
    musl("wcswidth", "int", f"{wide}|(size_t)amount", mode=3, file=ctype)
    musl("towupper towlower", "wint_t", "codepoint(trial)", mode=3, file="src/ctype/towctrans.c")
    musl("strlen", "size_t", text)
    musl("strnlen", "size_t", f"{text}|(size_t)(trial%23)")
    musl("strcmp strcasecmp strverscmp", "int", pair)
    musl("strncmp strncasecmp", "int", f"{pair}|(size_t)(trial%23)")
    musl("strchr strchrnul strrchr index rindex", "char *", f"{text}|(trial%3 == 0 ? 0 : 'a' + trial%6)")
    musl("strcpy strcat strstr strcasestr strpbrk", "char *", pair)
    musl("stpcpy", "char *", pair, actual="__stpcpy")
    musl("stpncpy", "char *", f"{pair}|(size_t)(trial%23)", actual="__stpncpy")
    musl("strncpy strncat", "char *", f"{pair}|(size_t)(trial%23)")
    musl("strlcpy strlcat", "size_t", f"{pair}|(size_t)(trial%33)")
    musl("strspn strcspn", "size_t", pair)
    musl("strsep", "char *", f"&next_char|{other}")
    musl("strtok_r", "char *", f"{pair}|&next_char")
    musl("memchr memrchr", "void *", f"{text}|text_digit(trial)|(size_t)amount")
    musl("memcpy mempcpy memmove", "void *", f"(void *)bank[0]|(void *)bank[1]|(size_t)amount")
    musl("memset", "void *", "(void *)bank[0]|text_digit(trial)|(size_t)amount")
    musl("memcmp bcmp", "int", "(void *)bank[0]|(const void *)bank[1]|(size_t)amount")
    musl("memccpy", "void *", "(void *)bank[0]|(void *)bank[1]|text_digit(trial)|(size_t)amount")
    musl("memmem", "void *", "(void *)bank[0]|(size_t)amount|(void *)bank[1]|(size_t)(trial%9)")
    musl("bcopy", "void", "(void *)bank[0]|(void *)bank[1]|(size_t)amount")
    musl("bzero", "void", "(void *)bank[0]|(size_t)amount")
    musl("swab", "void", "(void *)bank[0]|(void *)bank[1]|(ssize_t)amount")
    musl("wcslen", "size_t", wide, 3)
    musl("wcsnlen", "size_t", f"{wide}|(size_t)(trial%23)", 3)
    musl("wcscmp wcscasecmp", "int", wpair, 3)
    musl("wcsncmp wcsncasecmp wmemcmp", "int", f"{wpair}|(size_t)(trial%23)", 3)
    musl("wcspbrk wcsstr wcswcs wcscat wcscpy wcpcpy", "wchar_t *", wpair, 3)
    musl("wcsncat wcsncpy wcpncpy wmemcpy wmemmove", "wchar_t *", f"{wpair}|(size_t)(trial%23)", 3)
    musl("wmemset", "wchar_t *", f"{wide}|(wchar_t)codepoint(trial)|(size_t)(trial%23)", 3)
    musl("wcschr wcsrchr", "wchar_t *", f"{wide}|(wchar_t)(trial%2 ? 'a' : 0)", 3)
    musl("wmemchr", "wchar_t *", f"{wide}|(wchar_t)(trial%2 ? 'a' : 0)|(size_t)(trial%23)", 3)
    musl("wcsspn wcscspn", "size_t", wpair, 3)
    musl("wcstok", "wchar_t *", f"{wpair}|&next_wide", 3)
    std = "src/stdlib/{name}.c"
    for name, ret in (("atoi", "int"), ("atol", "long"), ("atoll", "long long")):
        musl(name, ret, text, file=std)
    for name, ret in (("abs", "int"), ("labs", "long"), ("llabs", "long long"), ("imaxabs", "intmax_t")):
        musl(name, ret, f"({ret})((int)(number()%2000000)-1000000)", file=std)
    for name, kind, ret in (("div","int","div_t"), ("ldiv","long","ldiv_t"), ("lldiv","long long","lldiv_t"),
                            ("imaxdiv","intmax_t","imaxdiv_t")):
        musl(name, ret, f"({kind})((int)(number()%2000000)-1000000)|({kind})(trial+1)", file=std)
    musl("bsearch", "void *", "&sort_key|(void *)bank[1]|(size_t)amount|(size_t)1|cmp_byte", 9, std)
    musl("qsort", "void", "(void *)bank[0]|(size_t)amount|(size_t)1|cmp_byte", 9, "src/stdlib/qsort_nr.c")
    def utf(names, ret, args):
        add("utf8", "utf8.h", names, ret, args, 4)
    utf("utf8cmp utf8casecmp", "int", pair)
    utf("utf8len utf8size utf8size_lazy utf8codepointcalcsize", "size_t", text)
    utf("utf8nlen utf8nsize_lazy", "size_t", f"{text}|(size_t)(trial%23)")
    utf("utf8ncasecmp utf8ncmp", "int", f"{pair}|(size_t)(trial%23)")
    utf("utf8cat utf8cpy utf8str utf8casestr utf8pbrk", "char *", pair)
    utf("utf8ncasestr", "char *", f"{text}|strlen({text})|{other}|strlen({other})")
    utf("utf8ncpy utf8ncat", "char *", f"{pair}|(size_t)(trial%23)")
    utf("utf8chr utf8rchr", "char *", f"{text}|codepoint(trial)")
    utf("utf8spn utf8cspn", "size_t", pair)
    utf("utf8valid", "char *", text)
    utf("utf8nvalid", "char *", f"{text}|strlen({text})")
    utf("utf8lwr utf8upr", "void", text)
    utf("utf8makevalid", "int", f"{text}|(int32_t)'?'")
    utf("utf8codepoint", "char *", f"{text}|(int32_t *)bank[2]")
    utf("utf8ncodepoint", "char *", f"{text}|(int32_t *)bank[2]|strlen({text})+1")
    utf("utf8rcodepoint", "char *", f"{text}+strlen({text})|(int32_t *)bank[2]")
    utf("utf8catcodepoint", "char *", f"{text}|codepoint(trial)|(size_t)6")
    utf("utf8codepointsize", "size_t", "codepoint(trial)")
    utf("utf8codepointvisualwidth utf8islower utf8isupper", "int", "codepoint(trial)")
    utf("utf8lwrcodepoint utf8uprcodepoint", "int32_t", "codepoint(trial)")
    utf("utf8sep", "char *", f"&next_char|{other}")
    def lz(names, args, mode=5, file="lib/lz4.c"):
        add("lz4", file, names, "int", args, mode)
    lz("LZ4_versionNumber LZ4_sizeofState", "")
    lz("LZ4_compressBound LZ4_decoderRingBufferSize", "amount")
    lz("LZ4_compress_default LZ4_compress_limitedOutput", f"{pair}|amount|512")
    lz("LZ4_compress_fast", f"{pair}|amount|512|1+(int)(trial%4)")
    lz("LZ4_compress_destSize", f"{pair}|&len_slot|64")
    lz("LZ4_compress", f"{pair}|amount")
    lz("LZ4_decompress_safe LZ4_uncompress_unknownOutputSize", f"{pair}|compressed|512", 6)
    lz("LZ4_decompress_safe_partial", f"{pair}|compressed|amount/2|512", 6)
    lz("LZ4_decompress_safe_usingDict", f"{pair}|compressed|512|(char *)bank[4]|64", 6)
    lz("LZ4_decompress_safe_partial_usingDict", f"{pair}|compressed|amount/2|512|(char *)bank[4]|64", 6)
    lz("LZ4_compress_HC", f"{pair}|amount|512|1+(int)(trial%9)", file="lib/lz4hc.c")
    lz("LZ4_sizeofStateHC LZ4_sizeofStreamStateHC", "", file="lib/lz4hc.c")
    lz("LZ4_compressHC", f"{pair}|amount", file="lib/lz4hc.c")
    lz("LZ4_compressHC2", f"{pair}|amount|1+(int)(trial%9)", file="lib/lz4hc.c")
    lz("LZ4_compressHC_limitedOutput", f"{pair}|amount|512", file="lib/lz4hc.c")
    lz("LZ4_compressHC2_limitedOutput", f"{pair}|amount|512|1+(int)(trial%9)", file="lib/lz4hc.c")
    def xx(names, ret, args):
        add("xxhash", "xxhash.c", names, ret, args, 7)
    xx("XXH_versionNumber","unsigned","")
    xx("XXH32","XXH32_hash_t","(void *)bank[0]|(size_t)amount|number()")
    xx("XXH64","XXH64_hash_t","(void *)bank[0]|(size_t)amount|(uint64_t)number()<<16")
    xx("XXH3_64bits","XXH64_hash_t","(void *)bank[0]|(size_t)amount")
    xx("XXH3_64bits_withSeed","XXH64_hash_t","(void *)bank[0]|(size_t)amount|(uint64_t)number()")
    xx("XXH3_128bits","XXH128_hash_t","(void *)bank[0]|(size_t)amount")
    xx("XXH3_128bits_withSeed XXH128","XXH128_hash_t","(void *)bank[0]|(size_t)amount|(uint64_t)number()")
    for bits in (32, 64, 128):
        val = f"*(XXH{bits}_hash_t *)bank[1]"
        xx(f"XXH{bits}_canonicalFromHash", "void", f"(XXH{bits}_canonical_t *)bank[0]|{val}")
        xx(f"XXH{bits}_hashFromCanonical", f"XXH{bits}_hash_t", f"(XXH{bits}_canonical_t *)bank[0]")
    xx("XXH128_isEqual","int","*(XXH128_hash_t *)bank[0]|*(XXH128_hash_t *)bank[1]")
    xx("XXH128_cmp","int","(void *)bank[0]|(void *)bank[1]")
    add("jsmn", "jsmn.h", "jsmn_init", "void", "parser", 8)
    add("jsmn", "jsmn.h", "jsmn_parse", "int", "parser|(char *)bank[0]|strlen((char *)bank[0])|(jsmntok_t *)bank[1]|32u", 8)
    for row in rows:
        row["file"] = ORDINARY_SOURCES[row["project"]][1] + "/" + row["file"]
    assert len(rows) == len({r["name"] for r in rows}) >= 150
    return dict(corpus="ordinary", architectures=ARCHES, optimizations=OPTS, seeds=SEEDS, trials=TRIALS,
                sources=ORDINARY_SOURCES, functions=sorted(rows, key=lambda x: (x["project"], x["name"])))


def ordinary_freeze(folder):
    src = source_files(folder)
    src.mkdir(parents=True, exist_ok=True)
    for name, (url, _, archive_hash) in ORDINARY_SOURCES.items():
        archive = src / f"{name}.tar.gz"
        if not archive.exists():
            with urllib.request.urlopen(url, timeout=45) as response:
                archive.write_bytes(response.read())
        if digest(archive) != archive_hash:
            raise ValueError(f"Upstream archive changed: {archive}")
        with tarfile.open(archive) as tar:
            tar.extractall(src, filter="data")
    logical = ordinary_manifest()
    path = folder / "manifest.json"
    if path.exists() and load(path) != json.loads(json.dumps(logical)):
        raise ValueError("Frozen ordinary corpus already exists with another manifest")
    dump(path, logical)
    print(f"Frozen {len(logical['functions'])} ordinary functions, digest {digest(path)}", flush=True)

def freeze(folder):
    fetch(folder)
    manifest = folder / "manifest.json"
    before = manifest.read_bytes() if manifest.exists() else None
    proposed = select(folder)
    serialized = (json.dumps(proposed, indent=2, sort_keys=True) + "\n").encode()
    if before is not None and before != serialized:
        raise ValueError("Frozen manifest would change. Use a new output directory.")
    manifest.write_bytes(serialized)
    print(f"Frozen {len(proposed['functions'])} functions, digest {digest(manifest)}", flush=True)


def pin(folder):
    target = folder / "exsanguinate"
    if not target.exists():
        shutil.copy2(ROOT / "build/exsanguinate", target)
    if digest(target) != BW_HASH:
        raise ValueError(f"Unexpected Exsanguinate binary: {target}")
    return target


def macho_text(path):
    content = path.read_bytes()
    magic, *_, commands, _, _, _ = struct.unpack_from("<8I", content)
    if magic != 0xFEEDFACF:
        raise ValueError(f"{path} is not a thin 64-bit Mach-O")
    cursor = 32
    for _ in range(commands):
        cmd, cmdsize = struct.unpack_from("<2I", content, cursor)
        if cmd == 0x19:
            sections, = struct.unpack_from("<I", content, cursor + 64)
            for index in range(sections):
                off = cursor + 72 + 80 * index
                sect, seg, addr, size, offset = struct.unpack_from("<16s16sQQI", content, off)
                if sect.rstrip(b"\0") == b"__text" and seg.rstrip(b"\0") == b"__TEXT":
                    return addr, content[offset:offset + size]
        cursor += cmdsize
    raise ValueError(f"Missing __TEXT,__text in {path}")


def text_records(output):
    for line in output.splitlines():
        match = re.match(r"([0-9a-f]+) \(__TEXT,__text\) .* (\S+)$", line)
        if match and not match[2].startswith(("ltmp", "Ltmp", "l_")):
            yield match[2].removeprefix("_"), int(match[1], 16)


def text_symbols(path, log):
    output = execute([LLVM / "llvm-nm", "-m", path], log)["stdout"]
    return dict(text_records(output))


def address_reference(output, base):
    addresses = {}
    for name, address in text_records(output):
        addresses.setdefault(str(address - base), []).append(name)
    return addresses


def discovery_addresses(truth):
    if "discovery_names_by_offset" in truth:
        return {int(offset): names for offset, names in truth["discovery_names_by_offset"].items()}
    table = {}
    for name, offset in truth["discovery_symbols_by_text_offset"].items():
        table.setdefault(offset, []).append(name)
    return table


def ghidra_command(folder, inputs, report, selection=None, export_metadata=False):
    script_dir = folder / "ghidra-script"
    script_dir.mkdir(exist_ok=True)
    script = script_dir / "BenchExport.java"
    if not script.exists() or script.read_text() != EXPORT:
        script.write_text(EXPORT)
    parent_tag = "-".join(filename.stem for filename in inputs)
    projects = report.parent / f"projects-{parent_tag}"
    projects.mkdir(exist_ok=True)
    for filename in inputs:
        if not filename.exists():
            raise FileNotFoundError(filename)
    cmd = [sys.executable, "-I", ROOT / "harness/slot.py", "ghidra", "--",
           GHIDRA / "support/analyzeHeadless", projects, "bench", "-import", *inputs, "-overwrite",
           "-max-cpu", "1", "-scriptPath", script_dir, "-postScript", "BenchExport.java", report]
    if selection:
        cmd.append(selection)
        if export_metadata:
            cmd.append("metadata")
    return [*cmd, "-deleteProject"]


def ordinary_includes(folder):
    src = source_files(folder)
    return [f"-I{src / ORDINARY_SOURCES[n][1] / tail}" for n, tail in
            (("xxhash", ""), ("lz4", "lib"), ("jsmn", ""))]


def ordinary_build(folder, run, arch, opt, manifest):
    src = source_files(folder)
    work = run / "portable"
    work.mkdir(exist_ok=True)
    musl = src / "musl-1.2.5"
    spec = [r for r in manifest["functions"] if r["project"] == "musl"]
    files = {src / row["file"] for row in manifest["functions"] if row["project"] in ("musl", "lz4", "xxhash")}
    files.add(musl / "src/stdlib/qsort.c")
    header = work / "musl.h"
    prefix = """#include <ctype.h>
#include <wchar.h>
#include <wctype.h>
#include <locale.h>
#include <inttypes.h>
#include <sys/types.h>
#include <stdlib.h>
#include <strings.h>
#include <string.h>
#define weak_alias(x,y)
#define hidden
"""
    public = {row["upstream_name"]: row["name"] for row in spec}
    for row in spec:
        public[row["symbol"]] = row["name"]
    public |= {"__memrchr": "musl_memrchr", "__strchrnul": "musl_strchrnul"}
    prefix += "".join(f"#undef {a}\n#define {a} {b}\n" for a,b in sorted(public.items()))
    prefix += "typedef int (*bench_qsort_cmp)(const void *, const void *);\n"
    for row in spec:
        content = (src / row["file"]).read_text()
        original_name = re.escape(row["symbol"])
        signature = re.search(rf"(?m)^([\w \t*]+?)\b(?:__)?{original_name}\s*\(([^{{}};]*)\)\s*\{{", content)
        if not signature:
            raise ValueError(f"Missing musl signature: {row}")
        params = re.sub(r"\bcmpfun\b", "bench_qsort_cmp", signature[2])
        prefix += f"extern {signature[1]} {row['name']}({params});\n"
    prefix += """
extern void __qsort_r(void *,size_t,size_t,int (*)(const void *,const void *,void *),void *);
"""
    header.write_text(prefix)
    (work / "endian.h").write_text("#define __BYTE_ORDER __ORDER_LITTLE_ENDIAN__\n"
                                   "#define __LITTLE_ENDIAN __ORDER_LITTLE_ENDIAN__\n")
    (work / "atomic.h").write_text("#define a_ctz_l(x) __builtin_ctzl(x)\n")
    for project, filename in (("utf8", "utf8.h"), ("jsmn", "jsmn.h")):
        unit = work / f"{project}.c"
        unit.write_text(f'#include "{src / ORDINARY_SOURCES[project][1] / filename}"\n')
        files.add(unit)
    objects, logs = [], []
    for i, file in enumerate(sorted(files)):
        obj = work / f"{i:03}-{file.stem}.o"
        flags = []
        if file.is_relative_to(musl):
            flags = [f"-I{work}", f"-I{file.parent}", "-include", header]
            original = file
            file = work / f"{i:03}-{file.name}"
            adapted = re.sub(r"(?m)^#undef +(\w+)[ \t]*$", lambda m: "" if m[1] in public else m[0],
                             original.read_text())
            file.write_text(f'#line 1 "{original}"\n'+adapted)
        log = work / f"{i:03}-{file.stem}.json"
        execute([CLANG, "-arch", arch, f"-{opt}", "-std=gnu11", "-fno-builtin", "-w",
                 *flags, "-c", file, "-o", obj], log)
        objects.append(obj)
    return objects


def compile_inputs(folder, arch, opt):
    src = source_files(folder)
    run = folder / f"{arch}-{opt}"
    run.mkdir(exist_ok=True)
    ray = run / "raymath.c"
    ray.write_text('#define RAYMATH_IMPLEMENTATION\n#include "raymath.h"\n')
    includes = [f"-I{src / 'raylib-5.5/src'}", f"-I{src / 'zlib-1.3.1'}"]
    files = [src / f"cglm-0.9.6/src/{name}.c" for name in CGLM_FILES]
    files += [ray, src / "zlib-1.3.1/adler32.c", src / "zlib-1.3.1/crc32.c"]
    manifest = load(folder / "manifest.json")
    ordinary = manifest.get("corpus") == "ordinary"
    objects = ordinary_build(folder, run, arch, opt, manifest) if ordinary else []
    for file in ([] if ordinary else files):
        obj = run / (file.stem + ".o")
        execute([CLANG, "-arch", arch, f"-{opt}", "-std=gnu11", *includes, "-c", file, "-o", obj],
                run / (file.stem + ".compile.json"))
        objects.append(obj)
    full, noexport, stripped = (run / basename for basename in ("full.dylib", "noexport.dylib", "stripped.dylib"))
    link = [CLANG, "-arch", arch, "-dynamiclib", *objects]
    execute([*link, "-o", full], run / "link.json")
    execute([*link, "-Wl,-no_exported_symbols", "-o", noexport], run / "link-noexport.json")
    execute([LLVM / "llvm-strip", "--strip-all", "-o", stripped, noexport], run / "strip.json")
    assert macho_text(noexport) == macho_text(stripped)
    assert not text_symbols(stripped, run / "stripped.nm.json")
    exports = execute(["/usr/bin/dyld_info", "-exports", stripped], run / "stripped.exports.json")["stdout"]
    assert not re.search(r"(?m)^\s*0x[0-9A-Fa-f]+\s", exports), exports
    return run, full, stripped


def write_truth(run, truth, base, code, sbase, stripped_code, discovery_truth, symbol_log):
    dump(run / "truth.json", {"text_base": base, "stripped_text_base": sbase,
                              "text_sha256": sha256(code).hexdigest(),
                              "stripped_text_sha256": sha256(stripped_code).hexdigest(),
                              "discovery_names_by_offset": address_reference(load(symbol_log)["stdout"], sbase),
                              "discovery_symbols_by_text_offset": {n: a - sbase for n, a in sorted(discovery_truth.items())},
                              "symbols_by_text_offset": {n: a - base for n, a in sorted(truth.items())}})
    (run / "text.bin").write_bytes(code)
    (run / "stripped-text.bin").write_bytes(stripped_code)


def disassemble(folder, run, full, stripped, manifest, ghidra_only=False):
    truth = text_symbols(full, run / "full.nm.json")
    base, code = macho_text(full)
    sbase, stripped_code = macho_text(stripped)
    discovery_truth = text_symbols(run / "noexport.dylib", run / "noexport.nm.json")
    names = {f["name"] for f in manifest["functions"]}
    assert names <= truth.keys(), sorted(names - truth.keys())
    selection = run / "selection.tsv"
    selection.write_text("".join(f"{truth[n] - base:x}\t{n}\n" for n in sorted(names)))
    write_truth(run, truth, base, code, sbase, stripped_code, discovery_truth, run / "noexport.nm.json")
    if not ghidra_only:
        bw = pin(folder)
        execute([bw, "decomp", full], run / "exsanguinate.decomp.json", check=False)
        execute([bw, "functions", stripped], run / "exsanguinate.starts.json", check=False)
    report = run / "ghidra"
    env = dict(os.environ, JAVA_HOME=str(JAVA), MAXMEM="1G")
    requirements = ((stripped, report / stripped.name / "starts.tsv"),
                    (full, report / full.name / "status.tsv"))
    for binary, required in requirements:
        if not required.exists() or (binary == full and len(required.read_text().splitlines()) != len(names)):
            chosen = selection if binary == full else None
            execute(ghidra_command(folder, [binary], report, chosen, export_metadata=True),
                    run / f"ghidra.{binary.stem}.headless.json", env=env, seconds=420)
        if not required.exists() or (binary == full and len(required.read_text().splitlines()) != len(names)):
            raise RuntimeError(f"Ghidra export missing or incomplete: {required}")


def load(path):
    return json.loads(path.read_text())


RUNNER = r"""
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include "cglm/cglm.h"
#include "raymath.h"
#include "zlib.h"

enum { WIDTH = 1024, SLOTS = 8 };
_Alignas(64) static unsigned char bank[SLOTS][WIDTH], expected[SLOTS][WIDTH];
static unsigned char ret[64], want[64];
static uint32_t rng;
static uint32_t number(void) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}
static float scalar(unsigned trial) {
    uint32_t word = number();
    if (trial == 0) return 1.0f + (int)(word % 8) * 0.125f;
    if (trial == 1) return ((int)(word % 19) - 9) * 0.25f;
    return ((int)(word % 2049) - 1024) * 0x1p-8f;
}
/* DOMAIN */
static void reset(unsigned trial, uint32_t seed, int bytes) {
    rng = seed ^ ((trial + 1u) * 0x9e3779b9u);
    for (int i = 0; i < SLOTS; ++i) {
        if (bytes) {
            for (int j = 0; j < WIDTH; ++j) {
                bank[i][j] = trial == 0 ? 0 : trial == 1 ? (unsigned char)j : (unsigned char)number();
            }
        } else {
            for (int j = 0; j < WIDTH; j += sizeof(float)) {
                float x = scalar(trial);
                memcpy(bank[i] + j, &x, sizeof x);
            }
        }
    }
    /* PREPARE */
    memset(ret, 0, sizeof ret);
    errno = 0;
}
static uint64_t hash(const unsigned char *bytes, size_t length, uint64_t value) {
    for (size_t i = 0; i < length; ++i) value = (value ^ bytes[i]) * 1099511628211ull;
    return value;
}
typedef void (*invoke)(void *, unsigned);
struct Case {
    const char *name;
    invoke call;
    unsigned fp_width, fp_count;
    uint32_t seed;
    int bytes;
    unsigned char fp_storage[SLOTS];
};
static int fp_near(const unsigned char *a, const unsigned char *b, unsigned w) {
    uint64_t x = 0, y = 0;
    memcpy(&x, a, w);
    memcpy(&y, b, w);
    const uint64_t sign = w == 4 ? UINT32_C(0x80000000) : UINT64_C(0x8000000000000000);
    const uint64_t inf = w == 4 ? UINT32_C(0x7f800000) : UINT64_C(0x7ff0000000000000);
    x &= ~sign; y &= ~sign;
    if (x > inf || y > inf) return x > inf && y > inf;
    if (x == inf || y == inf) return !memcmp(a, b, w);
    uint64_t ax = 0, by = 0;
    memcpy(&ax, a, w); memcpy(&by, b, w);
    if ((ax ^ by) & sign) return x + y <= 1;
    return x > y ? x - y <= 1 : y - x <= 1;
}
static int near_return(const struct Case *c) {
    unsigned size = c->fp_width * c->fp_count;
    if (!size) return !memcmp(ret, want, sizeof ret);
    for (unsigned i = 0; i < size; i += c->fp_width)
        if (!fp_near(ret+i, want+i, c->fp_width)) return 0;
    return !memcmp(ret+size, want+size, sizeof ret-size);
}
static int near_memory(const struct Case *c) {
    for (unsigned slot = 0; slot < SLOTS; ++slot) {
        unsigned size = 4 * c->fp_storage[slot];
        for (unsigned i = 0; i < size; i += 4)
            if (!fp_near(bank[slot]+i, expected[slot]+i, 4)) return 0;
        if (memcmp(bank[slot]+size, expected[slot]+size, WIDTH-size)) return 0;
    }
    return 1;
}
static void compare(const struct Case *c, void *original, void *candidate, int only_trial) {
    unsigned agree = 0, differ = 0, near = 0;
    uint64_t originals[TRIALS] = {0};
    for (unsigned trial = 0; trial < TRIALS; ++trial) {
        if (only_trial >= 0 && trial != (unsigned)only_trial) continue;
        reset(trial, c->seed, c->bytes);
        printf("original %s %u\n", c->name, trial); fflush(stdout);
        c->call(original, trial);
        memcpy(expected, bank, sizeof bank);
        memcpy(want, ret, sizeof ret);
        uint64_t value = hash(want, sizeof want, 14695981039346656037ull);
        originals[trial] = hash((const unsigned char *)&expected, sizeof expected, value);
        if (!candidate) continue;
        reset(trial, c->seed, c->bytes);
        printf("candidate %s %u\n", c->name, trial); fflush(stdout);
        c->call(candidate, trial);
        int ret_bad = memcmp(ret, want, sizeof ret) != 0;
        int mem_bad = memcmp(bank, expected, sizeof bank) != 0;
        near += (!mem_bad || near_memory(c)) && near_return(c);
        if (!ret_bad && !mem_bad) {
            ++agree;
            continue;
        }
        if (differ++ == 0) {
            printf("first-difference %u return %d memory %d expected-return ", trial, ret_bad, mem_bad);
            for (int j = 0; j < sizeof ret; ++j) printf("%02x", want[j]);
            printf(" actual-return ");
            for (int j = 0; j < sizeof ret; ++j) printf("%02x", ret[j]);
            if (mem_bad) {
                for (int i = 0; i < SLOTS; ++i) {
                    if (!memcmp(bank[i], expected[i], WIDTH)) continue;
                    for (int j = 0; j < WIDTH; ++j) {
                        if (bank[i][j] == expected[i][j]) continue;
                        printf(" slot %d byte %d expected %02x actual %02x", i, j, expected[i][j], bank[i][j]);
                        break;
                    }
                    break;
                }
            }
            printf("\n");
        }
    }
    printf("result %s %u %u", c->name, agree, differ);
    for (int i = 0; i < TRIALS; ++i) printf(" %016" PRIx64, originals[i]);
    puts("");
    printf("tolerant %s %u\n", c->name, near);
}
"""
RUNNER_MAIN = r"""
int main(int argc, char **argv) {
    if (argc != 4 && argc != 5) return 2;
    int only_trial = argc == 5 ? atoi(argv[4]) : -1;
    void *orig = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (!orig) { fprintf(stderr, "%s\n", dlerror()); return 3; }
    /* ORIGINAL_HANDLE */
    void *candidate = NULL;
    if (strcmp(argv[2], "-") != 0) {
        void *lib = dlopen(argv[2], RTLD_LAZY | RTLD_LOCAL);
        if (!lib) { fprintf(stderr, "%s\n", dlerror()); return 4; }
        unsigned char **image = dlsym(lib, "image");
        if (image) {
            for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
                if (strcmp(_dyld_get_image_name(i), argv[1]) != 0) continue;
                *image = (unsigned char *)_dyld_get_image_vmaddr_slide(i);
                break;
            }
        }
        char symbol[256];
        snprintf(symbol, sizeof symbol, "heldout_candidate_%s", argv[3]);
        candidate = dlsym(lib, symbol);
        if (!candidate) { fprintf(stderr, "%s\n", dlerror()); return 5; }
    }
    for (int i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (strcmp(argv[3], "--all") != 0 && strcmp(argv[3], cases[i].name) != 0) continue;
        void *fn = dlsym(orig, cases[i].name);
        if (!fn) { fprintf(stderr, "%s\n", dlerror()); return 6; }
        compare(&cases[i], fn, candidate, only_trial);
    }
    return 0;
}
"""
RUNTIME = r"""
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <complex.h>
#include "decomp_rt.h"
#include "zlib.h"

extern void __stack_chk_fail(void) __attribute__((noreturn));
#define ___stack_chk_fail(...) __stack_chk_fail()
#define ABS(a) _Generic((a), float: fabsf, double: fabs, long double: fabsl, default: llabs)(a)
static inline float heldout_sqrtf(float x) { return sqrtf(x); }
static inline double heldout_sqrt(double x) { return sqrt(x); }
static inline long double heldout_sqrtl(long double x) { return sqrtl(x); }
#define SQRT(a) _Generic((a), float: heldout_sqrtf, long double: heldout_sqrtl, default: heldout_sqrt)(a)
static inline float as_f32(float x) { return x; }
#define NEON_F32(x) _Generic((x), float: as_f32, default: bits_f32)(x)
#define NEON_fminnm(a,b) f32_bits(fminf(NEON_F32(a), NEON_F32(b)))
#define NEON_fmaxnm(a,b) f32_bits(fmaxf(NEON_F32(a), NEON_F32(b)))


typedef uint8_t undefined;
typedef uint8_t byte;
typedef uint16_t ushort;
typedef uint32_t uint;
typedef unsigned long ulong;
typedef unsigned long long ulonglong;
typedef long long longlong;
typedef int8_t sbyte;
typedef int16_t sword;
typedef uint16_t word;
typedef uint32_t dword;
typedef uint64_t qword;
typedef unsigned __int128 uint16byte;
#if __LDBL_MANT_DIG__ == 64
typedef long double float10;
#endif
"""


def shim():
    widths = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t", 16: "unsigned __int128"}
    lines = [RUNTIME]
    for n in range(1, 17):
        typ = next(typ for size, typ in widths.items() if size >= n)
        lines.append(f"typedef {typ} undefined{n};")
    for high in widths:
        for low in widths:
            if high + low <= 16:
                high_mask = f"(({widths[high]})(high))"
                low_mask = f"(({widths[low]})(low))"
                lines.append(f"#define CONCAT{high}{low}(high,low) "
                             f"((undefined{high + low})(((unsigned __int128){high_mask} << {low * 8}) | {low_mask}))")
            if high >= low:
                lines.append(f"#define SUB{high}{low}(value,offset) "
                             f"(({widths[low]})((({widths[high]})(value)) >> (8u * (offset))))")
                lines.append(f"#define ZEXT{low}{high}(value) (({widths[high]})(({widths[low]})(value)))")
                signed = "__int128" if low == 16 else f"int{low * 8}_t"
                lines.append(f"#define SEXT{low}{high}(value) (({widths[high]})(({signed})(value)))")
    for high in range(1, 17):
        for low in range(1, 17):
            if high in widths and low in widths:
                continue
            if high + low <= 16:
                hi = f"((unsigned __int128)(h) & ((((unsigned __int128)1) << {high * 8})-1))"
                lo = f"((unsigned __int128)(l) & ((((unsigned __int128)1) << {low * 8})-1))"
                lines.append(f"#define CONCAT{high}{low}(h,l) ((undefined{high+low})(({hi} << {low * 8}) | {lo}))")
            if high >= low and low < 16:
                mask = f"((((unsigned __int128)1) << {low * 8})-1)"
                lines.append(f"#define SUB{high}{low}(v,o) ((undefined{low})(((unsigned __int128)(v) >> (8u*(o))) & {mask}))")
    lines.append("#define HELDOUT_BITS(x) _Generic((x), float: f32_bits(x), double: f64_bits(x), default: (unsigned __int128)(x))")
    for n, typ in widths.items():
        lines.append(f"static inline {typ} heldout_read{n}(const void *p, size_t o) {{ {typ} x; memcpy(&x, (const char *)p + o, {n}); return x; }}")
        lines.append(f"static inline void heldout_write{n}(void *p, size_t o, {typ} x) {{ memcpy((char *)p + o, &x, {n}); }}")
    for n in (1, 2, 4, 8):
        lines.extend([f"#define CARRY{n}(a,b) carry{n * 8}((a),(b))",
                      f"#define SCARRY{n}(a,b) add_overflows{n * 8}((a),(b))",
                      f"#define SBORROW{n}(a,b) sub_overflows{n * 8}((a),(b))"])
    return "\n".join(lines) + "\n"


def normalize_arg(kind, param, name, index):
    if kind in VECTORS:
        size = 2 if kind == "mat2" else 3 if kind == "mat3" else 4
        c_type = f"float (*)[{size}]" if kind.startswith("mat") else "float *"
        return kind, f"({c_type})bank[{index}]", ""
    if kind in STRUCTS:
        return kind, f"*(const {kind} *)bank[{index}]", ""
    if kind == "bytes":
        return "const unsigned char *", f"(const unsigned char *)bank[{index}]", ""
    if kind.endswith(" *[]"):
        return "mat4 **", "(mat4 **)matrices", "mat4 *matrices[] = {(mat4 *)bank[0], (mat4 *)bank[1]};"
    if kind.endswith(" *"):
        return kind, f"({kind})bank[{index}]", ""
    if kind in {"float", "double"}:
        return kind, f"({kind})scalar(trial)", ""
    if kind in SCALARS:
        if name.startswith(("adler32", "crc32")):
            values = {"state": "(number() & 0xffffffffu)", "second": "(number() & 0xffffffffu)",
                      "op": "(1ul << (number() % 32u))", "length": "(trial == 0 ? 0 : number() % WIDTH)"}
            expression = values[param]
        elif name.endswith("_swizzle"):
            components = int(re.search(r"vec(\d)", name)[1])
            expression = " | ".join(f"(number() % {components}u) << {2 * k}" for k in range(components))
        elif name == "glmc_mat4_mulN":
            expression = "2"
        elif "_swap_" in name:
            components = int(re.search(r"mat(\d)", name)[1])
            expression = f"number() % {components}u"
        elif name.endswith("_identity_array"):
            expression = "number() % 4u"
        else:
            raise ValueError((name, kind, param))
        return kind, f"({kind})({expression})", ""
    raise ValueError((name, kind, param))


def ordinary_runner(manifest):
    wrappers, entries = [], []
    for i, row in enumerate(manifest["functions"]):
        name, ret = row["name"], row["ret"]
        arguments = row["args"]
        # Call through the compiler's upstream prototypes wherever visible.
        upstream = row["upstream_name"]
        if row["project"] in ("lz4", "xxhash", "jsmn"):
            ptr_type = f"__typeof__(&{upstream})"
            if upstream == "LZ4_decompress_safe_partial_usingDict":
                ptr_type = "int (*)(const char *,char *,int,int,int,const char *,int)"
        else:
            types = [ordinary_arg_type(arg) for arg in arguments]
            ptr_type = f"{ret} (*)({', '.join(types) or 'void'})"
        call = f"(({ptr_type})func)({', '.join(arguments)})"
        capture = f"{call};"
        if ret.endswith("*"):
            capture = f"const void *value = {call}; uint64_t relative = pointer_value(value); memcpy(ret,&relative,sizeof relative);"
        elif ret != "void":
            capture = f"{ret} value = {call}; memcpy(ret,&value,sizeof value);"
        if upstream in ("strsep", "strtok_r", "utf8sep", "wcstok"):
            state = "next_wide" if upstream == "wcstok" else "next_char"
            capture += f" uint64_t next = pointer_value({state}); memcpy(ret+8,&next,sizeof next);"
        if "&len_slot" in arguments:
            capture += " memcpy(ret+8,&len_slot,sizeof len_slot);"
        wrappers.append(f"static void call_{i}(void *func, unsigned trial) {{ {capture} }}")
        seeds = manifest["seeds"]
        seed = seeds[i % len(seeds)] ^ int(sha256(name.encode()).hexdigest()[:8], 16)
        entries.append(f'    {{"{name}", call_{i}, 4, 0, {seed}u, {row["mode"]}}},')
    runner = RUNNER.replace('#include "cglm/cglm.h"\n#include "raymath.h"\n#include "zlib.h"', ORD_HEADER)
    runner = runner.replace("/* DOMAIN */", ORD_DOMAIN).replace("/* PREPARE */", "prepare_ordinary(trial, bytes);")
    main = RUNNER_MAIN.replace("/* ORIGINAL_HANDLE */", "original_handle = orig;")
    return "\n".join([f'#define TRIALS {manifest["trials"]}', runner, *wrappers,
                      "static const struct Case cases[] = {", *entries, "};", main])


def ordinary_arg_type(arg):
    if arg in ("cmp_byte", "&next_char", "&next_wide"):
        return {"cmp_byte": "bench_compare", "&next_char": "char **", "&next_wide": "wchar_t **"}[arg]
    if arg == "&sort_key":
        return "const void *"
    cast = re.match(r"^\(([^()]+)\)", arg)
    if cast and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9 *]*", cast[1]):
        return cast[1]
    if arg.startswith("strlen("):
        return "size_t"
    return "int"



def runner_code(manifest):
    if manifest.get("corpus") == "ordinary":
        return ordinary_runner(manifest)
    wrappers, entries = [], []
    for i, row in enumerate(manifest["functions"]):
        name, ret = row["name"], row["ret"]
        normalized = [normalize_arg(kind, param, name, j) for j, (kind, param) in enumerate(row["params"])]
        types = ", ".join(t for t, _, _ in normalized) or "void"
        init = [statement for _, _, statement in normalized if statement]
        init += [f"__typeof__({expr}) value{j} = {expr};" for j, (typ, expr, _) in enumerate(normalized)]
        call = f"(({ret} (*)({types}))func)(" + ", ".join(f"value{j}" for j in range(len(normalized))) + ")"
        observe = f"{ret} result = {call}; memcpy(ret, &result, sizeof result);" if ret != "void" else call + ";"
        wrappers.append(f"static void call_{i}(void *func, unsigned trial) {{\n    " +
                        "\n    ".join([*init, observe]) + "\n}")
        seeds = manifest["seeds"]
        seed = seeds[i % len(seeds)] ^ int(sha256(name.encode()).hexdigest()[:8], 16)
        lanes = {"float": 1, "double": 1, "Vector2": 2, "Vector3": 3, "Vector4": 4,
                 "Quaternion": 4, "Matrix": 16, "float3": 3, "float16": 16}
        width = 8 if ret == "double" else 4
        storage = {"vec2": 2, "vec3": 3, "vec4": 4, "versor": 4, "mat2": 4, "mat3": 9,
                   "mat4": 16, "Vector3 *": 3, "Quaternion *": 4, "float *": 1}
        buffer_lanes = [str(storage.get(k, 0)) for k, _ in row["params"]]
        fields = ", ".join(buffer_lanes) if buffer_lanes else "0"
        entries.append(f'    {{"{name}", call_{i}, {width}, {lanes.get(ret, 0)}, {seed}u, '
                       f'{int(row["project"] == "zlib")}, {{{fields}}}}},')
    return "\n".join([f'#define TRIALS {manifest["trials"]}', RUNNER, *wrappers,
                      "static const struct Case cases[] = {", *entries, "};", RUNNER_MAIN])


def semantic_runner(folder, run, arch, manifest):
    src = source_files(folder)
    code = run / "runner.c"
    code.write_text(runner_code(manifest))
    runner = run / "runner"
    includes = ordinary_includes(folder) if manifest.get("corpus") == "ordinary" else [
        f"-I{src / 'cglm-0.9.6/include'}", f"-I{src / 'raylib-5.5/src'}", f"-I{src / 'zlib-1.3.1'}"]
    execute([CLANG, "-arch", arch, "-O0", "-std=gnu11", "-fno-strict-aliasing",
             *includes, code, "-o", runner], run / "runner.compile.json")
    return runner


def body_name(body):
    # Mask comments without changing offsets so a function signature may follow a warning.
    masked = re.sub(r"/\*.*?\*/|//[^\n]*", lambda m: " " * len(m[0]), body, flags=re.S)
    signature = re.search(r"\b([A-Za-z_]\w*)\s*\([^;{}]*?\)\s*\{", masked, flags=re.S)
    if signature:
        return signature[1], signature.span(1)
    return None, None


def native_bodies(raw):
    entries = {}
    portions = re.split(r"(?m)^// 0x([0-9a-f]+)([^\n]*)\n", raw)
    for address, header, body in zip(portions[1::3], portions[2::3], portions[3::3]):
        entries[int(address, 16)] = (header, body.strip() + "\n")
    return entries


def emitted(run, manifest, tool):
    truth = load(run / "truth.json")
    if tool == "exsanguinate":
        result = load(run / "exsanguinate.decomp.json")
        entries = native_bodies(result["stdout"])
    else:
        directory = run / "ghidra/full.dylib"
        statuses = {line.split("\t", 1)[0]: line.split("\t", 1)[1]
                    for line in (directory / "status.tsv").read_text().splitlines()}
    for row in manifest["functions"]:
        name = row["name"]
        if tool == "exsanguinate":
            address = truth["text_base"] + truth["symbols_by_text_offset"][name]
            status, body = entries.get(address, ("missing function", ""))
            if result["status"] != 0 and not body:
                status = f"tool exit {result['status']}"
        else:
            path = directory / f"{name}.c"
            body = path.read_text() if path.exists() else ""
            status = statuses.get(name, "missing status")
            if status.startswith("ok\t"):
                status = ""
        emitted_name, span = body_name(body)
        yield row, body, emitted_name, span, status.strip()


def dependency_declarations(folder, manifest):
    if manifest.get("corpus") == "ordinary":
        declarations = {}
        for row in manifest["functions"]:
            name = row["name"]
            if row["project"] in ("lz4", "xxhash", "jsmn"):
                declarations[name] = ""
            else:
                types = [ordinary_arg_type(arg) for arg in row["args"]]
                declarations[name] = f'extern {row["ret"]} {name}({", ".join(types) or "void"});\n'
        declarations["__qsort_r"] = ("extern void __qsort_r(void *, size_t, size_t, "
                                             "int (*)(const void *, const void *, void *), void *);\n")
        declarations |= dict.fromkeys(("malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset",
                                       "memcmp", "strlen", "strnlen", "strcmp", "strcpy", "strchr", "strtoul",
                                       "abort", "puts", "printf"), "")
        return "", declarations
    ray = source_files(folder) / "raylib-5.5/src/raymath.h"
    types = re.findall(r"(?ms)^typedef struct (?:Vector[234]|Matrix|float3|float16) \{.*?^}[^;]+;",
                       ray.read_text())
    assert len(types) == 6
    prefix = "#include <cglm/types.h>\n" + "\n".join(types) + "\ntypedef Vector4 Quaternion;\n"
    declarations = {}
    for row in manifest["functions"]:
        name = row["name"]
        kinds = [normalize_arg(k, p, name, i)[0] for i, (k, p) in enumerate(row["params"])]
        declarations[name] = f'extern {row["ret"]} {name}({", ".join(kinds) or "void"});\n'
    system = ("acosf", "asinf", "atan2f", "cosf", "fmodf", "memcpy", "memset", "modff", "sinf", "tan",
              "sqrt", "sqrtf", "fabsf", "powf", "fmaf", "fminf", "fmaxf", "floorf", "ceilf")
    declarations |= dict.fromkeys(system, "")
    return prefix, declarations


def c_signature(body, span):
    if not span:
        return None
    start, end = span
    head = re.sub(r"/\*.*?\*/|//[^\n]*", " ", body[:start], flags=re.S).strip()
    match = re.match(r"\s*\(([^{};]*)\)\s*\{", body[end:])
    if not match or not re.fullmatch(r"[a-zA-Z_][\w *]*", head):
        return None
    return head, match[1] or "void"


def mach_ranges(path):
    data = path.read_bytes()
    sections, = struct.unpack_from("<I", data, 16)
    cursor = 32
    for _ in range(sections):
        code, length = struct.unpack_from("<2I", data, cursor)
        if code == 0x19:
            name, vmaddr, size = struct.unpack_from("<16sQQ", data, cursor + 8)
            if name.rstrip(b"\0") not in (b"__PAGEZERO", b"__LINKEDIT"):
                yield vmaddr, vmaddr + size
        cursor += length


def mapped_type(type_name, size):
    m = re.fullmatch(r"(\w[\w ]*?)(\s*\*+)?((?:\[\d+\])*)", type_name)
    if m:
        base, ptrs, dimensions = m.groups()
        builtin = re.fullmatch(r"(?:undefined\d*|u?int\d*_t|u?int|float(?:10)?|double|long|short|char|byte|"
                               r"u?long(?:long)?|ushort|word|dword|qword|bool|char16_t|char32_t|wchar_t|"
                               r"(?:unsigned|signed) (?:char|short|int|long|long long)|long long)", base)
        if ptrs:
            return (base if builtin else "void") + ptrs.strip(), dimensions
        if dimensions and builtin:
            return base, dimensions
        if builtin and base != "undefined" and not re.match(r"undefined(?:[35679]|1[0-5])$", base):
            return base, ""
        if base in ("string", "TerminatedCString", "unicode") and size > 0:
            return "char", f"[{size}]"
    if size in (1, 2, 4, 8, 16):
        return f"undefined{size}", ""
    return None


def image_bindings(body, tool, run, name, truth, signatures, declarations, ranges):
    # Data and calls use the same original mapping, independently of candidate load address.
    words = set(re.findall(r"\b[A-Za-z_]\w*\b", body))
    called = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body))
    text_base = truth["text_base"]
    addresses = {n: text_base + offset for n, offset in truth["symbols_by_text_offset"].items()}
    per_name, storage, calls = {}, {}, {}
    if tool == "ghidra":
        meta = run / "ghidra/full.dylib" / f"{name}.symbols.tsv"
        if meta.exists():
            for line in meta.read_text().splitlines():
                kind, label, relative, size, type_name = line.split("\t", 4)
                offset = (int(relative, 16) + text_base) & ((1 << 64) - 1)
                row = (offset, int(size), type_name)
                if kind == "call":
                    calls[label] = row
                elif kind == "storage":
                    storage.setdefault(offset, []).append(row)
                else:
                    per_name.setdefault(label, []).append(row)

    def in_image(address, size=1):
        return any(start <= address and address + size <= end for start, end in ranges)

    lines, bound, unresolved = [], [], []
    for word in sorted(words):
        bare = word.removeprefix("_")
        data_address = re.fullmatch(r"data_([0-9a-fA-F]+)", word)
        named_address = re.fullmatch(r"_?(?:DAT|UNK|PTR|s|u|switchD|caseD)_[A-Za-z0-9_]*?([0-9a-fA-F]{8,16})", word)
        if data_address and in_image(int(data_address[1], 16)):
            lines.append(f"#define {word} ((uint64_t)(image + 0x{data_address[1]}))")
            bound.append((word, "explicit address", int(data_address[1], 16), None, "uint64_t"))
        if word in called:
            possible = calls.get(word) or calls.get(bare)
            if not possible and re.fullmatch(r"FUN_[0-9a-fA-F]{8,16}", bare):
                possible = (int(bare[4:], 16), 0, "")
            address = addresses.get(word, addresses.get(bare, possible[0] if possible else None))
            if address is None or not in_image(address) or bare == name:
                continue
            decl_name = word if word in declarations else bare
            if decl_name in declarations and declarations[decl_name]:
                prototype = re.fullmatch(r"extern (.+?) "+re.escape(decl_name)+r"\(([^;]*)\);\s*", declarations[decl_name])
                signature = tuple(prototype.groups()) if prototype else None
            elif bare in declarations:
                signature = None
                if bare not in addresses:
                    continue
                lines.append(f"#define {word} ((__typeof__(&{bare}))(image + 0x{address:x}))")
                bound.append((word, "public callee", address, None, "__typeof__"))
                continue
            else:
                signature = signatures.get(address)
                if not signature and possible:
                    match = re.fullmatch(r"(.+?) [\w:]+\(([^()]*)\)", possible[2])
                    if match:
                        signature = tuple(match.groups())
                if not signature:
                    unresolved.append((word, address, "no callable prototype"))
                    continue
            if not signature:
                continue
            ret, args = signature
            placeholder = f"heldout_decl_{len(bound)}"
            lines.append(f"extern {ret} {placeholder}({args});")
            lines.append(f"#define {word} ((__typeof__(&{placeholder}))(image + 0x{address:x}))")
            bound.append((word, "callee", address, None, f"{ret} ({args})"))
            continue
        if tool != "ghidra" or word.startswith("heldout_"):
            continue
        candidates = per_name.get(word, []) + per_name.get(bare, [])
        if named_address:
            address = int(named_address[1], 16)
            if candidates and all(item[0] != address for item in candidates):
                address = candidates[0][0]
            sizes = storage.get(address, [])
            if word.startswith(("_DAT_", "_UNK_")):
                if sizes:
                    candidates = sorted(sizes, key=lambda r: (-r[1], r[2])) + candidates
            else:
                candidates += sorted(sizes, key=lambda r: (-r[1], r[2]))
            if word.startswith("PTR_"):
                candidates.insert(0, (address, 8, "void *"))
        if not candidates:
            continue
        # A one-byte unknown listing label is weaker evidence than a sized p-code access.
        candidates.sort(key=lambda r: r[1] <= 1 and r[2] in ("", "undefined"))
        options = [(a, size, type_name, mapped_type(type_name, size)) for a, size, type_name in candidates]
        hit = next((r for r in options if r[3] and r[1] > 0 and in_image(r[0], r[1])), None)
        if not hit:
            unresolved.append((word, candidates[0][0], "no supported matching storage type"))
            continue
        address, size, type_name, (kind, dims) = hit
        cast = f"{kind} (*){dims}" if dims else f"{kind} *"
        lines.append(f"#define {word} (*(({cast})(image + 0x{address:x})))")
        bound.append((word, "typed data", address, size, type_name))
    return "\n".join(lines) + "\n", bound, unresolved


SUBFIELD = r"(?P<value>\b[A-Za-z_]\w*(?:\[[^]\n]+\])?)\._(?P<offset>\d+)_(?P<width>1|2|4|8|16)_"


def lower_fields(body):
    read_count = 0
    def read(match):
        nonlocal read_count
        read_count += 1
        return f"heldout_read{match['width']}(&({match['value']}), {match['offset']})"
    def assign(match):
        target, off, width, expression = (match[k] for k in ("value", "offset", "width", "expr"))
        return f"heldout_write{width}(&({target}), {off}, HELDOUT_BITS(({re.sub(SUBFIELD, read, expression)})));"
    body, writes = re.subn(SUBFIELD + r"\s*=(?!=)\s*(?P<expr>[^;{}]+);", assign, body)
    body = re.sub(SUBFIELD, read, body)
    return body, {"reads": read_count, "writes": writes}


def candidates(folder, run, arch, manifest, tool, jobs):
    dest = run / tool
    dest.mkdir(exist_ok=True)
    runtime = dest / "shim.h"
    runtime.write_text(shim() + (ORD_HEADER if manifest.get("corpus") == "ordinary" else ""))
    code_files = []
    records = {}
    types, declarations = dependency_declarations(folder, manifest)
    src = source_files(folder)
    includes = ordinary_includes(folder) if manifest.get("corpus") == "ordinary" else [f"-I{src / 'cglm-0.9.6/include'}", f"-I{src / 'zlib-1.3.1'}"]
    bindings = {}
    truth = load(run / "truth.json")
    ranges = list(mach_ranges(run / "full.dylib"))
    signatures = {}
    if tool == "exsanguinate":
        for address, (_, body) in native_bodies(load(run / "exsanguinate.decomp.json")["stdout"]).items():
            prototype = c_signature(body, body_name(body)[1])
            if prototype:
                signatures[address] = prototype
    for row, body, _, span, _ in emitted(run, manifest, tool):
        prototype = c_signature(body, span)
        if prototype:
            signatures[truth["text_base"] + truth["symbols_by_text_offset"][row["name"]]] = prototype
    for row, body, emitted_name, span, status in emitted(run, manifest, tool):
        name = row["name"]
        records[name] = dict(project=row["project"], emitted=bool(span), compiler_object=False, status="refused")
        if status or not span:
            records[name]["cause"] = status or "no C function body"
            if body:
                (dest / f"{name}.partial.c").write_text(body)
            continue
        symbol = f"heldout_candidate_{name}"
        start, end = span
        body = body[:start] + symbol + body[end:]
        # Preprocessing the original emitted name supports direct recursive calls.
        prelude = '#include "shim.h"\n'
        called = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)) - {symbol}
        dependencies = sorted({word.removeprefix("_") for word in called if word.removeprefix("_") in declarations})
        if any(declarations[dep] for dep in dependencies):
            prelude += types
        for dep in dependencies:
            prelude += declarations[dep]
            if f"_{dep}" in called and dep not in truth["symbols_by_text_offset"]:
                prelude += f"#define _{dep} {dep}\n"
        prelude += f"#define {emitted_name} {symbol}\n"
        adapted, bound, unresolved = image_bindings(body, tool, run, name, truth, signatures, declarations, ranges)
        prelude += adapted
        body, fields = lower_fields(body)
        bindings[name] = {"bound": bound, "unresolved": unresolved, "subpiece": fields}
        path = dest / f"{name}.c"
        path.write_text(prelude + body)
        code_files.append(path)

    def build(path):
        obj = path.with_suffix(".o")
        result = execute([CLANG, "-arch", arch, "-O0", "-std=gnu11", "-w", "-fwrapv",
                          "-fno-builtin", "-fno-strict-aliasing", "-ffp-contract=off",
                          f"-I{folder}", f"-I{ROOT / 'harness'}", *includes, "-c", path, "-o", obj],
                         check=False, seconds=15)
        return path.stem, obj, result

    objects, compile_rows = [], []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for name, obj, result in pool.map(build, code_files):
            compile_rows.append(result)
            if result["status"] == 0:
                records[name].update(compiler_object=True, status="compiled")
                objects.append(obj)
            else:
                records[name].update(status="compile_failed", cause=first_error(result))
    dump(dest / "compile.json", compile_rows)
    dump(dest / "bindings.json", bindings)
    if not objects:
        return records
    image = dest / "image.c"
    image.write_text("unsigned char *image;\n")
    library = dest / "recompiled.dylib"
    link = execute([CLANG, "-arch", arch, "-dynamiclib", "-Wl,-undefined,dynamic_lookup",
                    image, *objects, "-o", library], dest / "link.json", check=False)
    if link["status"] != 0:
        for row in records.values():
            if row["status"] == "compiled":
                row.update(status="link_failed", cause=first_error(link))
        return records
    return records


def first_error(result):
    stderr = result["stderr"]
    found = re.search(r"(?:fatal )?error: (.*)", stderr)
    return found[1] if found else stderr.strip().split("\n")[0] or str(result["status"])


def results_by_name(output):
    return {parts[1]: (int(parts[2]), int(parts[3]), parts[4:])
            for line in output.splitlines() if line.startswith("result ") and (parts := line.split())}


def test_candidates(run, full, runner, tool, records, baseline):
    dest = run / tool
    library = dest / "recompiled.dylib"
    raw = []
    for name, row in records.items():
        if row["status"] != "compiled":
            continue
        if name not in baseline:
            row.update(status="baseline_failed", cause="original run did not return a complete sample")
            continue
        result = execute([runner, full, library, name], check=False, seconds=3)
        raw.append(result)
        found = results_by_name(result["stdout"]).get(name)
        last_call = [line for line in result["stdout"].splitlines() if line.startswith(("original ", "candidate "))]
        if result["status"] != 0 or not found:
            stage = last_call[-1] if last_call else ""
            if result["status"] in (4, 5, 6) or "symbol not found" in result["stderr"].lower():
                state, cause = "link_failed", first_error(result)
            elif stage.startswith("candidate "):
                state, cause = "differs", f"candidate runtime {result['status']} at {stage}"
            else:
                state, cause = "baseline_failed", f"original runtime {result['status']} at {stage}"
            row.update(status=state, cause=cause)
            if state == "differs":
                row["runtime_failure"] = result["status"]
        elif baseline[name][2] != found[2]:
            row.update(status="baseline_failed", cause="original observation changed across processes")
        else:
            agree, differ, _ = found
            near = re.search(rf"(?m)^tolerant {re.escape(name)} (\d+)$", result["stdout"])
            near_count = int(near[1]) if near else 0
            row.update(status="differs" if differ else "agrees", matching_calls=agree, differing_calls=differ,
                       tolerant_matching_calls=near_count, tolerant_agrees=near_count == agree + differ)
            if differ:
                row["cause"] = next(line for line in result["stdout"].splitlines() if line.startswith("first-difference"))
    dump(dest / "runtime.json", raw)
    dump(dest / "verdicts.json", records)
    return records


def without_start_hints(stripped, path):
    data = bytearray(stripped.read_bytes())
    cursor = 32
    commands, = struct.unpack_from("<I", data, 16)
    removed = []
    for _ in range(commands):
        cmd, length = struct.unpack_from("<2I", data, cursor)
        if cmd == 0x26:
            struct.pack_into("<2I", data, cursor + 8, 0, 0)
            removed.append("LC_FUNCTION_STARTS")
        if cmd == 0x19:
            sections, = struct.unpack_from("<I", data, cursor + 64)
            for i in range(sections):
                off = cursor + 72 + i * 80
                name, = struct.unpack_from("<16s", data, off)
                name = name.rstrip(b"\0")
                if name in (b"__unwind_info", b"__eh_frame"):
                    struct.pack_into("<Q", data, off + 40, 0)
                    removed.append(name.decode())
        cursor += length
    if "LC_FUNCTION_STARTS" not in removed:
        raise ValueError("Missing LC_FUNCTION_STARTS in input binary")
    path.write_bytes(data)
    assert macho_text(path) == macho_text(stripped)
    return removed


def no_hints(folder, configurations):
    report = folder / "no-hints"
    report.mkdir(exist_ok=True)
    inputs = []
    metadata = {}
    for arch, opt in configurations:
        run = folder / f"{arch}-{opt}"
        target = report / f"{run.name}.dylib"
        removed = without_start_hints(run / "stripped.dylib", target)
        log = report / f"{run.name}.native.json"
        execute([pin(folder), "functions", target], log)
        metadata[run.name] = {"removed": removed, "file_sha256": digest(target), "native": str(log)}
        inputs.append(target)
    dump(report / "metadata.json", metadata)
    env = dict(os.environ, JAVA_HOME=str(JAVA))
    for binary in inputs:
        if not (report / f"ghidra/{binary.name}/starts.tsv").exists():
            execute(ghidra_command(folder, [binary], report / "ghidra"),
                    report / f"{binary.stem}.ghidra.headless.json", env=env, seconds=420)
    counts = {}
    for arch, opt in configurations:
        run = folder / f"{arch}-{opt}"
        tool_logs = (report / f"{run.name}.native.json", report / f"ghidra/{run.name}.dylib/starts.tsv")
        counts[run.name] = starts(run, *tool_logs, report / f"{run.name}.json")
    dump(report / "summary.json", counts)


def starts(run, native_path=None, ghidra_path=None, output=None):
    truth_data = load(run / "truth.json")
    table = discovery_addresses(truth_data)
    size = (run / "stripped-text.bin").stat().st_size
    sbase = truth_data["stripped_text_base"]
    native = load(native_path or run / "exsanguinate.starts.json")
    if native["status"] != 0:
        raise RuntimeError("Native discovery command failed")
    exsanguinate = {}
    outside = {}
    for line in native["stdout"].splitlines():
        match = re.match(r"^(?:0x)?([0-9a-f]+)\s+.*$", line)
        if match:
            offset = int(match[1], 16) - sbase
            (exsanguinate if 0 <= offset < size else outside)[offset] = line
    ghidra = {}
    for line in (ghidra_path or run / "ghidra/stripped.dylib/starts.tsv").read_text().splitlines():
        off, name = line.split("\t", 1)
        ghidra[int(off, 16)] = name
    counts = {"truth": len(table), "exsanguinate_outside_text": outside}
    for name, discovered in (("exsanguinate", exsanguinate), ("ghidra", ghidra)):
        matches = table.keys() & discovered.keys()
        misses = table.keys() - discovered.keys()
        extras = discovered.keys() - table.keys()
        counts[name] = dict(hits=len(matches), misses=len(misses), extras=len(extras),
                            missed={hex(k): table[k] for k in sorted(misses)},
                            extra={hex(k): discovered[k] for k in sorted(extras)})
    dump(output or run / "discovery.json", counts)
    return counts


def controls(folder, run, arch, full, runner):
    src = run / "controls.c"
    src.write_text(r"""
#include <stddef.h>
extern int FloatEquals(float x, float y);
extern void glmc_vec2_one(float v[2]);
extern unsigned long adler32_z(unsigned long s, const unsigned char *b, size_t n);
#ifdef PLANT
#define DELTA 1
#else
#define DELTA 0
#endif
int heldout_candidate_FloatEquals(float x, float y) { return FloatEquals(x, y) ^ DELTA; }
void heldout_candidate_glmc_vec2_one(float v[2]) {
    glmc_vec2_one(v);
    v[1] += DELTA;
}
unsigned long heldout_candidate_adler32_z(unsigned long s, const unsigned char *b, size_t n) {
    return adler32_z(s, b, n) ^ DELTA;
}
""")
    checks = {}
    for planted in (0, 1):
        lib = run / f"control-{planted}.dylib"
        execute([CLANG, "-arch", arch, "-dynamiclib", "-Wl,-undefined,dynamic_lookup",
                 *(["-DPLANT"] if planted else []), src, "-o", lib], run / f"control-{planted}.compile.json")
        for name in ("FloatEquals", "glmc_vec2_one", "adler32_z"):
            result = execute([runner, full, lib, name], run / f"control-{planted}.{name}.json")
            agree, differ, _ = results_by_name(result["stdout"])[name]
            assert (agree, differ) == ((0, TRIALS) if planted else (TRIALS, 0)), (name, planted, result)
            checks[f"{planted}:{name}"] = {"matches": agree, "differences": differ}
    return checks


def counts(records):
    return dict(Counter(r["status"] for r in records.values())) | {
        "selected": len(records), "emitted": sum(r["emitted"] for r in records.values()),
        "compiled": sum(r["compiler_object"] for r in records.values()),
        "matching_calls_completed": sum(r.get("matching_calls", 0) for r in records.values()),
        "differing_calls_completed": sum(r.get("differing_calls", 0) for r in records.values()),
        "runtime_failures": sum("runtime_failure" in r for r in records.values()),
        "tolerant_agrees": sum(r.get("tolerant_agrees", r["status"] == "agrees") for r in records.values()),
    }


def score(folder, run, arch, manifest, jobs):
    full = run / "full.dylib"
    runner = semantic_runner(folder, run, arch, manifest)
    truth = execute([runner, full, "-", "--all"], run / "original.json", check=False, seconds=25)
    originals = results_by_name(truth["stdout"])
    diagnostics = controls(folder, run, arch, full, runner) if manifest.get("corpus") != "ordinary" else {}
    discovery = starts(run)
    summary = {"original_cases": len(originals), "controls": diagnostics}
    summary["discovery"] = {k: {j: v[j] for j in ("hits", "misses", "extras")}
                            for k, v in discovery.items() if k in ("exsanguinate", "ghidra")}
    summary["truth_starts"] = discovery["truth"]
    for tool in ("exsanguinate", "ghidra"):
        records = candidates(folder, run, arch, manifest, tool, jobs)
        test_candidates(run, full, runner, tool, records, originals)
        summary[tool] = counts(records)
        print(run.name, tool, summary[tool], flush=True)
    dump(run / "summary.json", summary)


def failure_category(row):
    cause = row.get("cause", "")
    if row["status"] == "differs":
        if "runtime_failure" in row:
            return "candidate signal or timeout"
        returned = "return 1" in cause
        memory = "memory 1" in cause
        return "return and memory" if returned and memory else "return value" if returned else "argument memory"
    if row["status"] != "compile_failed":
        return re.sub(r"result \d+ of a call", "result of a call", cause) if cause else row["status"]
    if re.search(r"undeclared identifier '_?(?:DAT|UNK|PTR)_", cause):
        return "unbound data address"
    if re.search(r"not a structure or union|array type|brackets are not allowed", cause):
        return "recovered aggregate used as scalar or invalid C array syntax"
    if re.search(r"too (?:many|few) arguments", cause):
        return "call argument count"
    if re.search(r"integer to pointer|pointer to integer|incompatible.*conversion", cause):
        return "integer or pointer type mismatch"
    if re.search(r"call to undeclared function", cause):
        return "unprovided intrinsic or callee declaration"
    if re.search(r"unknown type|use of undeclared identifier", cause):
        return "missing type, global, or register temporary"
    return "other C diagnostic"


def aggregate(folder, configurations, summary):
    tools = ("exsanguinate", "ghidra")
    scorecard = {tool: Counter() for tool in tools}
    failures = {tool: {} for tool in tools}
    projects = {tool: {} for tool in tools}
    paired = Counter()
    for arch, opt in configurations:
        key = f"{arch}-{opt}"
        if key not in summary:
            continue
        all_rows = {t: load(folder / key / t / "verdicts.json") for t in tools}
        assert all_rows[tools[0]].keys() == all_rows[tools[1]].keys()
        for tool, rows in all_rows.items():
            scorecard[tool].update(summary[key][tool])
            for row in rows.values():
                state = row["status"]
                group = projects[tool].setdefault(row["project"], Counter())
                group.update([state, "selected"])
                if state not in ("agrees",):
                    failures[tool].setdefault(state, Counter()).update([failure_category(row)])
        for name, left in all_rows[tools[0]].items():
            right = all_rows[tools[1]][name]
            if not all(r["status"] in ("agrees", "differs") for r in (left, right)):
                continue
            paired.update([f'{left["status"]}/{right["status"]}', "eligible"])
    out = {"aggregate": scorecard, "failures": failures, "projects": projects,
           "paired_both_executed": paired}
    dump(folder / "details.json", out)
    return out


EXAMPLES = (
    ('exsanguinate', 'arm64-O2', 'MatrixIdentity', 'Reports an unsupported hidden aggregate return.'),
    ('exsanguinate', 'arm64-O2', 'FloatEquals', 'Reports an untranslated instruction in a scalar comparison.'),
    ('exsanguinate', 'x86_64-O2', 'glmc_vec4_mul', 'Reports an untranslated instruction in a vector multiply.'),
    ('exsanguinate', 'arm64-O0', 'QuaternionSlerp', 'Refuses a call-result location.'),
    ('exsanguinate', 'arm64-O2', 'Vector3Angle', 'Sends eight arguments to the two-argument atan2f.'),
    ('exsanguinate', 'arm64-O2', 'adler32', 'Passes an integer in place of the checksum buffer pointer.'),
    ('exsanguinate', 'arm64-O0', 'glmc_mat3_identity', 'Passes an integer address to the libc memory routine.'),
    ('exsanguinate', 'arm64-O2', 'Vector2Add', 'Returns one float for a two-float result.'),
    ('exsanguinate', 'arm64-O2', 'Vector3Normalize', 'Changes the return bytes for normalized three-component output.'),
    ('exsanguinate', 'x86_64-O2', 'QuaternionFromMatrix', 'Crashes when called through the original signature.'),
    ('ghidra', 'arm64-O2', 'MatrixIdentity', 'Writes through an explicit output argument when the original uses a hidden return register.'),
    ('ghidra', 'arm64-O2', 'QuaternionIdentity', 'Prints an invalid array return declarator.'),
    ('ghidra', 'arm64-O2', 'Vector3Add', 'Returns a scalar float for a three-float result.'),
    ('ghidra', 'arm64-O2', 'glmc_mat3_mulv', 'Changes bytes in the output buffer of a matrix-vector multiply.'),
    ('ghidra', 'arm64-O2', 'glmc_vec4_mul', 'Changes bytes in the output buffer of a component-wise multiply.'),
    ('ghidra', 'arm64-O2', 'glmc_mat4_inv', 'Assigns the result to a C array.'),
    ('ghidra', 'x86_64-O2', 'glmc_vec3_cross', 'The subpiece rewrite succeeds. The emitted insertps intrinsic still lacks a portable declaration.'),
    ('ghidra', 'arm64-O2', 'glmc_vec2_fract', 'Produces different bytes in the destination vector on a seeded input.'),
    ('ghidra', 'arm64-O2', 'crc32_z', 'Prints an unresolved CRC32 instruction helper.'),
    ('ghidra', 'x86_64-O2', 'Vector2Rotate', 'Prints a call to the sine/cosine helper without the angle.'),
)


def reproduce_cases(folder):
    selection_path = folder / "example-selection.json"
    if not selection_path.exists():
        dump(selection_path, EXAMPLES)
    selection = load(selection_path)
    dest = folder / "examples"
    dest.mkdir(exist_ok=True)
    reproduced = []
    for tool, config, name, purpose in selection:
        run = folder / config
        tool_dir = run / tool
        record = load(tool_dir / "verdicts.json")[name]
        state = record["status"]
        assert state in ("refused", "compile_failed", "differs"), (config, tool, name, record)
        full = run / "full.dylib"
        slug = f"{tool}-{config}-{name}"
        work = dest / slug
        work.mkdir(exist_ok=True)
        evidence = {"tool": tool, "config": config, "name": name, "purpose": purpose, "result": record}
        raw = tool_dir / f"{name}.c"
        if state == "refused":
            truth = load(run / "truth.json")
            addr = truth["text_base"] + truth["symbols_by_text_offset"][name]
            result = execute([pin(folder), "decomp", full, hex(addr)], work / "decompile.json")
            assert native_bodies(result["stdout"])[addr][0].strip() == record["cause"], (name, result)
            shutil.copy2(tool_dir / f"{name}.partial.c", work / "emitted.c")
        else:
            shutil.copy2(raw, work / "emitted.c")
            shutil.copy2(tool_dir / "shim.h", work / "shim.h")
            compile_row = next(row for row in load(tool_dir / "compile.json") if str(raw) in row["command"])
            replacements = {str(raw): work / "emitted.c", str(raw.with_suffix(".o")): work / "single.o"}
            cmd = [replacements.get(word, word) for word in compile_row["command"]]
            result = execute(cmd, work / "compile.json", check=False)
            if state == "compile_failed":
                assert result["status"] != 0 and first_error(result) == record["cause"], (name, result)
            else:
                assert result["status"] == 0, (name, result)
                library = work / "single.dylib"
                image = tool_dir / "image.c"
                execute([CLANG, "-arch", config.rsplit("-", 1)[0], "-dynamiclib", "-Wl,-undefined,dynamic_lookup",
                         image, work / "single.o", "-o", library], work / "link.json")
                trial = re.search(r"(?:first-difference | at candidate \S+ )(\d+)", record["cause"])[1]
                result = execute([run / "runner", full, library, name, trial], work / "execute.json",
                                 check=False, seconds=3)
                if "runtime_failure" in record:
                    assert result["status"] == record["runtime_failure"], (name, result)
                else:
                    assert results_by_name(result["stdout"])[name][1] == 1, (name, result)
        dump(work / "result.json", evidence)
        reproduced.append(evidence)
    dump(dest / "summary.json", reproduced)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("freeze", "freeze-ordinary", "decompile", "score", "summarize", "no-hints", "examples"))
    p.add_argument("--folder", type=Path, default=DEFAULT)
    p.add_argument("--arch", choices=ARCHES)
    p.add_argument("--opt", choices=OPTS)
    p.add_argument("--jobs", type=int, default=2)
    args = p.parse_args()
    folder = args.folder.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(folder).free < 12 * 1024 ** 3:
        p.error("Benchmark requires at least 12 GiB free")
    pin(folder)
    if args.phase == "freeze-ordinary":
        ordinary_freeze(folder)
        return
    if args.phase == "freeze":
        freeze(folder)
        return
    manifest = load(folder / "manifest.json")
    configurations = [(arch, opt) for arch in ARCHES for opt in OPTS
                      if args.arch in (None, arch) and args.opt in (None, opt)]
    if args.phase == "examples":
        reproduce_cases(folder)
        return
    if args.phase == "no-hints":
        no_hints(folder, configurations)
        return
    if args.phase == "summarize":
        summary = {f"{arch}-{opt}": load(folder / f"{arch}-{opt}/summary.json")
                   for arch, opt in configurations if (folder / f"{arch}-{opt}/summary.json").exists()}
        dump(folder / "summary.json", summary)
        aggregate(folder, configurations, summary)
        print(json.dumps(summary, indent=2))
        return
    for arch, opt in configurations:
        run = folder / f"{arch}-{opt}"
        if args.phase == "decompile":
            run, full, stripped = compile_inputs(folder, arch, opt)
            disassemble(folder, run, full, stripped, manifest)
        else:
            score(folder, run, arch, manifest, args.jobs)


if __name__ == "__main__":
    main()
