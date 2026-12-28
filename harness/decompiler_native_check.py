"""Exercise datatest trial with tiny synthetic functions and check its C as text."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

X64 = "x86:LE:64:default:gcc"
A64 = "AARCH64:LE:64:v8A:default"
HIGH = 0x700000001000
LOW = 0x4000
# mov eax, 7 / ret and mov eax, 5 / ret. File order differs from address order.
CHUNKS = [(HIGH, "b807000000c3"), (LOW, "b805000000c3")]
SYMBOLS = [(HIGH, "seven"), (LOW, "five")]
SCRIPT = ["lo fu seven", "dec", "print C", "lo fu r0x4000", "decompile", "print C",
          "print C", "quit", "lo fu missing"]


def fixture(path, *, arch=X64, chunks=CHUNKS, symbols=SYMBOLS, script=SCRIPT, space="ram"):
    root = ET.Element("decompilertest")
    image = ET.SubElement(root, "binaryimage", arch=arch)
    for addr, data in chunks:
        ET.SubElement(image, "bytechunk", space=space, offset=hex(addr), readonly="true").text = data
    for addr, name in symbols:
        ET.SubElement(image, "symbol", space=space, offset=hex(addr), name=name)
    commands = ET.SubElement(root, "script")
    for command in script:
        ET.SubElement(commands, "com").text = command
    for name, count in [("seven", "1"), ("five", "2")]:
        ET.SubElement(root, "stringmatch", name=name, min=count, max=count).text = name + r"\("
    ET.ElementTree(root).write(path, encoding="utf-8")


def run(binary, action, path, *args, code=0):
    result = subprocess.run([binary, "datatest", action, path, *args], text=True,
                            capture_output=True, timeout=30)
    if result.returncode != code or (code == 2 and result.stdout):
        raise AssertionError(f"{path.name}: expected {code}, got {result.returncode}\n"
                             f"{result.stdout}\n{result.stderr}")
    return result.stdout


def functions(text, expected):
    actual = re.findall(r"(\w+)\([^()\n]*\)\s*\{([^{}]*)\}", text)
    if [name for name, _ in actual] != [name for name, _ in expected]:
        raise AssertionError(f"Unexpected function names or order: {text!r}")
    for (_, body), (_, value) in zip(actual, expected):
        if not re.search(rf"\breturn\b[^;]*\b(?:0x0*{value}|{value})[uUlL]*\s*;", body):
            raise AssertionError(f"Expected return value {value} in {body!r}")


def prototypes(binary, directory):
    path = directory / "prototype.xml"
    # lea rax, [rdi + rsi] / ret. Both input slots are full-width.
    name = "a10_sum"
    commands = ["lo fu " + name, "dec", "print C"]

    def emit(script):
        fixture(path, chunks=[(LOW, "488d0437c3")], symbols=[(LOW, name)], script=script)
        return run(binary, "trial", path)

    baseline = emit(commands)
    if any(len(re.findall(rf"\b{slot}\b", baseline)) < 2 for slot in ("a1", "a2")):
        raise AssertionError(f"Expected a two-register function, got {baseline}")
    prefix = f"parse line extern uint8 {name}("

    def declaration(args):
        return prefix + args + ");"

    def renamed(first, second):
        return re.sub(r"\ba[12]\b", lambda m: {"a1": first, "a2": second}[m[0]], baseline)

    for arglist, left, right in [
        ("uint8 input, int8 input_tail", "input", "input_tail"),
        ("char *base, uint8 delta", "base", "delta"),
        ("void **a10, uint8 a100", "a10", "a100"),
    ]:
        result = emit([declaration(arglist), *commands])
        if result != renamed(left, right):
            raise AssertionError(f"Unexpected transformation for {arglist}: {baseline!r} -> {result!r}")

    pointer_result = f"parse line extern int4 *{name}(float4 *base, uint8 delta);"
    if emit([pointer_result, *commands]) != renamed("base", "delta"):
        raise AssertionError("Pointers to floats still occupy integer registers")
    valid = declaration("uint8 left, uint8 right")
    later = emit([*commands, valid, "print C"])
    if later != baseline + renamed("left", "right"):
        raise AssertionError(f"Declaration should only affect the second print: {later!r}")
    no_return = f"parse line extern void {name}(uint8 left, uint8 right);"
    changed = emit([*commands, no_return, "print C"])
    if not changed.startswith(baseline + "void ") or re.search(r"return [^;]", changed[len(baseline):]):
        raise AssertionError(f"void must discard the result at the second print only: {changed!r}")
    if emit([valid, no_return, *commands]) != baseline:
        raise AssertionError("conflicting return types should leave inference unchanged")
    ignored = [
        "uint8 only", "uint8 x, uint8 y, uint8 z", "uint8 x, uint8 x",
        "uint8 a2, uint8 x", "uint8 x, uint8 a1", "uint8 a10_sum, uint8 y",
        "uint8 x, uint8 for", "uint8 x, uint8 _Reserved", "uint8 x, uint8 2bad",
        "uint8 x, uint8 x-y", "uint8 x, uint8 uint64_t", "uint8 x, uint8",
        "float8 x, uint8 y", "uint1 x, uint8 y", "uint8 x, ...",
        "uint8 (*callback)(int), uint8 y", "uint8 x[4], uint8 y",
    ]
    for arglist in ignored:
        result = emit([declaration(arglist), *commands])
        if result != baseline:
            raise AssertionError(f"Unsafe parameter rename for {arglist}: {result}")
    if emit([valid, declaration("uint8 x, uint8 y"), *commands]) != baseline:
        raise AssertionError("Conflicting declarations must not change the output")
    print(f"5 parameter naming checks and {len(ignored) + 1} ignored declarations passed")


def call_prototypes(binary, directory):
    path = directory / "calls.xml"
    # edi = 7, esi = 11, call 0x5000, eax = 5, ret.
    code = "bf07000000be0b000000e8f10f0000b805000000c3"
    commands = ["lo fu caller", "dec", "print C"]
    decl = "parse line extern void sink(int4);"
    mapping = "map function r0x5000 sink nocode"

    def emit(script, mapped=False):
        symbols = [(LOW, "caller")]
        if not mapped:
            symbols.append((0x5000, "sink"))
        fixture(path, chunks=[(LOW, code)], symbols=symbols, script=script)
        return run(binary, "trial", path)

    baseline = emit(commands)
    one = emit([decl, *commands])
    functions(one, [("caller", 5)])
    if not re.search(r"\b(?:7|0x0*7)[uUlL]*\b", one) or re.search(r"\b(?:11|0x0*b)[uUlL]*\b", one, re.I):
        raise AssertionError(f"Declared call must consume only edi: {one}")
    if one == baseline or emit([*commands, decl, "print C"]) != baseline + one:
        raise AssertionError(f"Declaration visibility failed: {baseline!r} -> {one!r}")
    if emit([mapping, decl, *commands], mapped=True) != one:
        raise AssertionError("Mapped and image symbols should resolve the same declaration")
    if emit([decl, mapping, *commands], mapped=True) != emit([mapping, *commands], mapped=True):
        raise AssertionError("A later mapping cannot activate an earlier declaration")
    for other in ["void sink(int4, ...)", "void sink(float8)", "void sink()",
                  "void sink(int4,int4,int4,int4,int4,int4,int4)"]:
        if emit([f"parse line extern {other};", *commands]) != baseline:
            raise AssertionError(f"Unsupported declaration changed code: {other}")
    if emit([decl, "parse line extern int4 sink(int4);", *commands]) != baseline:
        raise AssertionError("Conflicting call declarations should preserve inference")
    print("Call arity, symbol visibility, conflicts and unsupported declarations passed")


def test(binary, directory):
    path = directory / "case.xml"
    listing = directory / "output.c"
    fixture(path)
    output = run(binary, "trial", path)
    functions(output, [("seven", 7), ("five", 5), ("five", 5)])
    listing.write_text(output, encoding="utf-8")
    report = json.loads(run(binary, "check", path, listing))
    if report["passed"] != 2 or [row["count"] for row in report["checks"]] != [1, 2]:
        raise AssertionError(report)
    fixture(path, script=["option integerformat dec", "parse line extern float8 seven();", *SCRIPT])
    if run(binary, "trial", path) != output:
        raise AssertionError("Unsupported floating-point and formatting directives must leave C unchanged")
    # mov w0, 5 / ret on AArch64.
    fixture(path, arch=A64, chunks=[(LOW, "a0008052c0035fd6")], symbols=[],
            script=["map fun r0x4000 five", "decompile", "print C"])
    functions(run(binary, "trial", path), [("five", 5)])

    invalid = {
        "windows-abi": dict(arch="x86:LE:64:default:windows"),
        "wrong-space": dict(space="CODE"),
        "overlap": dict(chunks=[*CHUNKS, (LOW + 1, "c3")]),
        "duplicate-name": dict(symbols=[*SYMBOLS, (LOW + 1, "five")]),
        "missing": dict(script=["lo fu absent", "print C"]),
        "unmapped": dict(script=["lo fu 0x7777", "print C"]),
        "malformed-address": dict(script=["lo fu 0x", "print C"]),
        "unaligned": dict(arch=A64, script=["lo fu 0x4001", "print C"]),
        "no-selected-function": dict(script=["print C"]),
        "no-c-output": dict(script=["lo fu seven", "print raw"]),
        "no-print": dict(script=["lo fu seven", "dec", "quit"]),
        "no-partial-output": dict(script=["lo fu seven", "print C", "lo fu missing", "print C"]),
        "external": dict(script=["map fun r0x4000 five nocode", "lo fu five", "print C"]),
    }
    for name, kwargs in invalid.items():
        bad = directory / f"{name}.xml"
        fixture(bad, **kwargs)
        run(binary, "trial", bad, code=2)
    print(f"3 synthetic trials, 2 C text checks and {len(invalid)} refusals passed")


def installed(binary, directory, folder, *, matcher=None):
    outcomes = {}
    totals = dict(eligible=0, emitted=0, refused=0, passed=0, mismatched=0, unsupported=0,
                  skipped_checks=0)
    listing = directory / "installed.c"
    for path in sorted(folder.glob("*.xml")):
        root = ET.parse(path)
        if root.find("binaryimage").get("arch") not in {X64, A64}:
            continue
        totals["eligible"] += 1
        n = len(root.findall("stringmatch"))
        trial = subprocess.run([binary, "datatest", "trial", path], capture_output=True, timeout=30)
        if trial.returncode == 2 and not trial.stdout and b"InvalidSpec" in trial.stderr:
            totals["refused"] += 1
            totals["skipped_checks"] += n
            outcomes[path.name] = ["skipped"] * n
            reason = trial.stderr.decode().splitlines()[0] if b"function at " in trial.stderr else "unsupported fixture"
            print(f"{path.name}: refused ({n} checks skipped) {reason}")
            continue
        if trial.returncode != 0 or not trial.stdout.strip():
            raise AssertionError(f"{path.name}: trial failed {trial.returncode} {trial.stderr!r}")
        totals["emitted"] += 1
        listing.write_bytes(trial.stdout)
        match = subprocess.run([matcher or binary, "datatest", "check", path, listing],
                               capture_output=True, timeout=30)
        if match.returncode not in (0, 1, 2) or not match.stdout:
            raise AssertionError(f"{path.name}: matcher failed {match.returncode} {match.stderr!r}")
        report = json.loads(match.stdout)
        expected = 2 if report["unsupported"] else int(report["mismatched"] > 0)
        keys = ("passed", "mismatched", "unsupported")
        if match.returncode != expected or len(report["checks"]) != n or sum(report[k] for k in keys) != n:
            raise AssertionError(f"{path.name}: inconsistent matcher report {report}")
        outcomes[path.name] = [r["status"] for r in report["checks"]]
        for key in keys:
            totals[key] += report[key]
        print(f"{path.name}: " + ", ".join(f"{report[k]} {k}" for k in keys))
    if not totals["emitted"]:
        raise AssertionError(f"No usable native trial output in {folder}")
    print("Native C text with parameter names and explicit void returns:", json.dumps(totals))
    return totals, outcomes


def compare(previous, current, folder, directory, output):
    # The candidate matcher evaluates both C listings against the same XML.
    before, older = installed(previous, directory, folder, matcher=current)
    after, newer = installed(current, directory, folder, matcher=current)
    if older.keys() != newer.keys():
        raise ValueError("different sets of eligible programs")
    changes = []
    retained = gained = lost = 0
    for filename in older:
        for index, (a, b) in enumerate(zip(older[filename], newer[filename], strict=True), 1):
            if a == b:
                retained += a == "pass"
                continue
            gained += b == "pass"
            lost += a == "pass"
            changes.append(dict(file=filename, check=index, before=a, after=b))
    if before["passed"] != retained + lost or after["passed"] != retained + gained:
        raise ValueError("inconsistent per-check verdicts")
    verdict = dict(baseline_sha256=sha256(previous.read_bytes()).hexdigest(),
                   candidate_sha256=sha256(current.read_bytes()).hexdigest(),
                   matcher="candidate", before=before, after=after, retained=retained,
                   gained=gained, lost=lost, changes=changes)
    output.write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf8")
    print(f"Same matcher, same XML. Retained {retained}, gained {gained}, lost {lost}.")
    if lost:
        raise SystemExit("Previously matching C checks were lost. Inspect the comparison JSON.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    parser.add_argument("--fixtures", type=Path, help="also report text matches on installed datatests")
    parser.add_argument("--baseline", type=Path, help="also emit C with this earlier binary")
    parser.add_argument("--changes", type=Path, help="save per-expectation differences as JSON")
    args = parser.parse_args()
    if (args.baseline or args.changes) and not (args.baseline and args.changes and args.fixtures):
        parser.error("comparison requires --baseline, --changes and --fixtures")
    with tempfile.TemporaryDirectory(prefix="sang-native-") as tmp:
        test(args.sang.resolve(), Path(tmp))
        prototypes(args.sang.resolve(), Path(tmp))
        call_prototypes(args.sang.resolve(), Path(tmp))
        if args.baseline:
            compare(args.baseline.resolve(), args.sang.resolve(), args.fixtures, Path(tmp), args.changes)
        elif args.fixtures:
            installed(args.sang.resolve(), Path(tmp), args.fixtures)
