"""Check Exsanguinate against LLVM on symbols from two locally compiled objects."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

PROGRAM = r"""
namespace orchard {
namespace fruit {
struct Apple {
    int count;
    Apple(int);
    ~Apple();
    Apple& operator+=(Apple const&);
    bool operator==(Apple const&) const;
    explicit operator bool() const;
    int weigh() const &;
    int weigh() &&;
};
Apple::Apple(int n) : count(n) {}
Apple::~Apple() {}
Apple& Apple::operator+=(Apple const& other) { count += other.count; return *this; }
bool Apple::operator==(Apple const& other) const { return count == other.count; }
Apple::operator bool() const { return count != 0; }
int Apple::weigh() const & { return count; }
int Apple::weigh() && { return count; }
Apple& local() { static Apple a(4); return a; }
thread_local Apple current(3);
int pick(int n) { return n; }
int pick(double n) { return int(n); }
void pick(Apple const&, Apple const&, Apple*, Apple*) {}
void visit(int (*)(int), int (&)[4], int Apple::*, int (Apple::*)() const &) {}
template<class T, int N> struct Crate {
    T cells[N];
    T& at(int i) { return cells[i]; }
};
template struct Crate<int, 3>;
template<class T> T choose(T a, T b) { return a < b ? a : b; }
template int choose<int>(int, int);
template<class... T> void pack(T const&...) {}
template void pack<int, double, Apple>(int const&, double const&, Apple const&);
void café(Apple const&) {}
void repeat(Crate<int, 1> const&, Crate<int, 2> const&, Crate<int, 3> const&,
            Crate<int, 4> const&, Crate<int, 5> const&, Crate<int, 5> const&) {}
void stack(Crate<Crate<Apple, 3>, 2> const&, Crate<Apple, 3> const&) {}
struct Base { virtual Base *clone(); virtual int size(); };
struct Mid : virtual Base { Mid(); Mid *clone() override; int size() override; };
struct Top : Mid { Top(); Top *clone() override; };
Base *Base::clone() { return this; }
int Base::size() { return 1; }
Mid::Mid() {}
Mid *Mid::clone() { return this; }
int Mid::size() { return 2; }
Top::Top() {}
Top *Top::clone() { return this; }
struct Left { virtual int left(); };
struct Right { virtual int right(); };
struct Both : Left, Right { int left() override; int right() override; };
int Left::left() { return 1; }
int Right::right() { return 2; }
int Both::left() { return 3; }
int Both::right() { return 4; }
} }
extern "C" int plain(int n) { return n; }
"""


def llvm(name):
    return shutil.which(name) or f"/opt/homebrew/opt/llvm/bin/{name}"


def run(*args):
    return subprocess.check_output(args, text=True, timeout=30)


def compiled(root, target):
    source = root / "fruit.cc"
    obj = root / "fruit.o"
    source.write_text(PROGRAM)
    run("clang++", "-target", target, "-std=c++17", "-O0", "-c", source, "-o", obj)
    names = run(llvm("llvm-nm"), "--defined-only", "--just-symbol-name", obj).splitlines()
    macho = "apple" in target
    assert ("_plain" if macho else "plain") in names
    symbols = sorted({s for s in names if s.startswith("__Z" if macho else "_Z")})
    texts = run(llvm("llvm-cxxfilt"), "-_" if macho else "-n", *symbols).splitlines()
    assert len(symbols) == len(texts) and len(symbols) >= 25, (target, symbols)
    unchanged = [s for s, t in zip(symbols, texts) if s == t]
    allowed = {"__ZN7orchard5fruit7currentE$tlv$init"} if macho else set()
    assert set(unchanged) <= allowed, unchanged
    for marker in ("pick(int)", "pick(double)", "Apple::Apple(int)", "Apple::~Apple()",
                   "pack<int, double,", "Crate<orchard::", "operator+=", "weigh() const &",
                   "café(", "repeat(", "choose<int>", "non-virtual thunk to ", "guard variable for ",
                   "covariant return thunk to ", "construction vtable for ", "VTT for "):
        assert any(marker in t for t in texts), (target, marker)
    return symbols, texts


def check_batch(binary, symbols, texts):
    lines = run(binary, "demangle", *symbols).splitlines()
    assert len(lines) == len(symbols), (len(lines), len(symbols))
    for raw, text, got in zip(symbols, texts, lines):
        assert text == got, (raw, text, got)
    rows = json.loads(run(binary, "demangle", "--json", *symbols))
    assert [r["symbol"] for r in rows] == symbols
    assert [r["text"] for r in rows] == texts
    return [r["kind"] for r in rows]


def check_compiled(root, binary, target):
    symbols, texts = compiled(root, target)
    kinds = check_batch(binary, symbols, texts)
    # Check classification from ABI tags, independently of the printed phrases.
    tags = {"TV": "address-table", "TI": "address-table", "TS": "typeinfo-name",
            "TW": "tls-wrapper", "TH": "tls-init", "Th": "thunk", "GV": "guard",
            "TT": "address-table", "TC": "address-table", "Tv": "thunk", "Tc": "thunk"}
    for raw, text, kind in zip(symbols, texts, kinds):
        expected = "unchanged" if raw == text else tags.get(raw.lstrip("_")[1:3], "symbol")
        assert kind == expected, (raw, expected, kind)
    kept = kinds.count("unchanged")
    print(f"{target} matched LLVM on {len(symbols) - kept} decoded names and {kept} unchanged")
    return symbols


def check_policy(binary, symbols):
    same = ["", "plain", "_plain", "_Z1?i", "_Z1é", 'a"b', "a\\b", "café", "_Z", "_ZN", "__Z99wrong", "_Z1fS_",
            "_Z1fT_", "_ZN1A", "_Z1fv junk", "_Z1fv@V1", "__Z1fv@@V2", "___Z1fv",
            "___Z4mainv_block_invoke_2", "_RNvC1a1b", "?f@@YAHH@Z", "_GLOBAL__I_plain",
            "DW.ref._Z99bad", "DW.ref.plain", "_Z1f" + "P" * 500 + "i", "_Z4092" + "x" * 4092]
    extra = [("_GLOBAL__I__Z1fv", "_GLOBAL__I_f()", "global"),
             ("_GLOBAL_.D._Z1fv", "_GLOBAL_.D.f()", "global"),
             ("DW.ref._ZTI1A", "DWARF Debug typeinfo for A", "dwarf-reference"),
             ("_Z1fi.isra.0", "f(int) (.isra.0)", "symbol"),
             ("_Z1fi", "f(int)", "symbol"), ("_Z1fi", "f(int)", "symbol")]
    batch = [(s, s, "unchanged") for s in same] + extra
    raw, text, kinds = zip(*batch)
    assert check_batch(binary, list(raw), list(text)) == list(kinds)
    boundary = "_Z4090" + "x" * 4090
    assert run(binary, "demangle", boundary) == "x" * 4090 + "\n"
    assert run(binary, "demangle", "--", "--file", "--json") == "--file\n--json\n"
    assert run(binary, "demangle", *symbols) == run(binary, "demangle", *symbols)
    print(f"{len(same)} preserved inputs, {len(extra)} wrapper, suffix and repeat checks passed")


def rejected(binary, *args):
    result = subprocess.run([binary, "demangle", *args], capture_output=True, timeout=10)
    assert result.returncode == 2 and not result.stdout and result.stderr, (args, result)


def check_files(root, binary, names):
    path = root / "names.txt"
    for args in ([], ["--"], ["--json"], ["--file"], ["--file", path, "_Z1fv"],
                 ["--file", path], ["_Z1fi", "bad\nname"], ["--json", "bad\tname"]):
        rejected(binary, *args)
    for invalid in (b"_Z1fi\n\xff", b"_Z1fi\nbad\x00name", b"x" * 2097153):
        path.write_bytes(invalid)
        rejected(binary, "--file", path)
    path.write_bytes(b"")
    assert run(binary, "demangle", "--json", "--file", path) == "[]\n"
    expected = run(binary, "demangle", *names)
    records = json.loads(run(binary, "demangle", "--json", *names))
    copies = 1 + 65536 // len(expected)
    path.write_bytes("\r\n".join(names * copies).encode())
    assert run(binary, "demangle", "--file", path) == expected * copies
    assert json.loads(run(binary, "demangle", "--json", "--file", path)) == records * copies
    path.write_bytes(b"\n_Z1fi\n\n")
    assert run(binary, "demangle", "--file", path) == "\nf(int)\n\n"
    print(f"File and argument checks passed, including {len(names)*copies} ordered rows")


def main():
    if not __debug__:
        sys.exit("Run without -O to enable comparisons")
    if len(sys.argv) != 2:
        sys.exit("usage: demangle_check.py EXSANGUINATE")
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        names = check_compiled(root, binary, "x86_64-linux-gnu")
        names += check_compiled(root, binary, "arm64-apple-macos13")
        check_policy(binary, names)
        check_files(root, binary, names)


if __name__ == "__main__":
    main()
