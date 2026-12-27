"""Check address-based Program Diff with synthetic data and an optional local Ghidra oracle."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from slot import slot  # noqa: E402


def project(regions, **extra):
    return {"bloodwork_project": 1, "processor": "x86", "language": "x86:LE:64:default",
            "regions": regions, "functions": []} | extra


def block(at, size, **extra):
    return {"address": hex(at), "size": size, "name": "block", "permissions": "rw", **extra}


def report(binary, directory, a, b, left=None, right=None, error=None):
    args = [binary, "diff"]
    for name, data in (("base.json", a), ("target.json", b),
                       ("base.bytes", left), ("target.bytes", right)):
        if data is None:
            continue
        path = directory / name
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        args.append(path)
    initial = {path: Path(path).read_bytes() for path in args[2:]}
    run = subprocess.run(args, capture_output=True, timeout=30)
    assert all(Path(path).read_bytes() == data for path, data in initial.items())
    if error:
        assert run.returncode and not run.stdout and error.encode() in run.stderr, run
        return None
    assert run.returncode == 0 and not run.stderr, run
    value = json.loads(run.stdout)
    assert value["bloodwork_program_diff"] == 1, value
    assert value["ranges_total"] == sum(x["ranges_total"] for x in value["changes"]), value
    assert value["ranges_omitted"] == sum(x["ranges_total"] - len(x["ranges"]) for x in value["changes"]), value
    for x in value["changes"]:
        spans = [(int(r["start"], 16), int(r["end"], 16)) for r in x["ranges"]]
        assert all(s < e for s, e in spans), x
        assert all(a[1] < b[0] for a, b in zip(spans, spans[1:])), x
        assert x["addresses_total"] >= sum(e - s for s, e in spans), x
    return value


def addresses(result):
    return {row["type"]: {n for r in row["ranges"]
                          for n in range(int(r["start"], 16), int(r["end"], 16))}
            for row in result["changes"]}


def fixture():
    a = project([block(0x1000, 8, file_offset=0), block(0x2000, 2, initialized=False)],
                comments=[{"address": "0x1004", "type": "pre", "text": "base"}],
                labels=[{"address": "0x1005", "name": "original"}],
                bookmarks=[{"address": "0x1006", "type": "Note", "category": "check",
                            "description": "base"}])
    b = project([block(0x1000, 10, file_offset=0), block(0x2000, 2, file_offset=10)],
                comments=[{"address": "ram:00001004", "type": "PRE", "text": "target"}],
                labels=[{"address": "0x1005", "name": "updated"}],
                bookmarks=[{"address": "0x1006", "type": "Note", "category": "check",
                            "description": "target"}])
    return a, b, bytes(8), b"\0\1\1" + bytes(9)


def check(binary, d):
    a, b, left, right = fixture()
    expected = {"bytes": {0x1001, 0x1002}, "memory_added": {0x1008, 0x1009},
                "initialized": {0x2000, 0x2001}, "comments": {0x1004},
                "symbols": {0x1005}, "bookmarks": {0x1006}}
    result = report(binary, d, a, b, left, right)
    assert result["sidecars"] and result["compared_bytes"] == 8, result
    assert addresses(result) == expected, result
    result = report(binary, d, b, a, right, left)
    assert addresses(result) == {"memory_removed": expected["memory_added"],
                                 "uninitialized": expected["initialized"],
                                 **{k: expected[k] for k in ("bytes", "comments", "symbols", "bookmarks")}}, result
    result = report(binary, d, a, b)
    assert not result["sidecars"] and result["compared_bytes"] == 0, result
    assert addresses(result) == {k: v for k, v in expected.items() if k != "bytes"}, result
    assert not report(binary, d, a, a, left, left)["changes"]

    # Packed imports carry both memory (including initialization) and the regions projection.
    packed = project([block(0x9000, 4)], memory=[
        {"start": "0x9000", "size": 4, "name": "block", "permissions": "rw", "initialized": False}],
        symbols=[{"address": "0x9000", "name": "sym", "kind": "function", "symbol_id": "1"}])
    moved = copy.deepcopy(packed)
    moved["memory"][0].update(initialized=True, comment="rewrite")
    moved["symbols"][0]["symbol_id"] = "2"
    assert addresses(report(binary, d, packed, moved)) == {
        "memory_attributes": set(range(0x9000, 0x9004)), "initialized": set(range(0x9000, 0x9004))}
    moved["regions"][0]["size"] = 6
    report(binary, d, packed, moved, error="AmbiguousMemory")

    # XML content placement uses virtual address, independent of backing file offsets.
    data1, data2 = b"xAB", b"ABzzz"
    one = project([block(0x1000, 4, contents=[{"relative": 2, "file_offset": 1, "length": 2}])],
                  sidecar_sha256=hashlib.sha256(data1).hexdigest())
    two = project([block(0x1000, 4, contents=[{"relative": 3, "file_offset": 1, "length": 1},
                                            {"relative": 2, "file_offset": 0, "length": 1}])],
                  sidecar_sha256=hashlib.sha256(data2).hexdigest())
    result = report(binary, d, one, two, data1, data2)
    assert not result["changes"] and result["compared_bytes"] == 2, result
    data3 = b"BBzzz"
    two["sidecar_sha256"] = hashlib.sha256(data3).hexdigest()
    assert addresses(report(binary, d, one, two, data1, data3)) == {"bytes": {0x1002}}
    report(binary, d, one, two, data1, data2, error="InvalidSidecar")
    two["regions"][0]["contents"][0]["relative"] = 2
    report(binary, d, one, two, data1, data3, error="AmbiguousMemory")

    # Invalid and ambiguous inputs never produce a partial JSON report.
    report(binary, d, a, b, left, error="usage")
    report(binary, d, a, b, left[:-1], right, error="InvalidSidecar")
    report(binary, d, a, project(b["regions"], language="x86:BE:64:default"), error="IncompatibleAddressSpace")
    report(binary, d, a, project(b["regions"], language="x86:LE:32:default"), error="IncompatibleAddressSpace")
    report(binary, d, a, {**a, "processor": "ARM"}, error="IncompatibleAddressSpace")
    report(binary, d, a, b'{"bloodwork_project":1,"regions":[],"regi\\u006fns":[]}', error="InvalidProject")
    report(binary, d, a, project([block(1, 10), block(2, 10)]), error="AmbiguousMemory")
    report(binary, d, a, project([block(0xfffffffffffffff0, 32)]), error="AmbiguousMemory")
    report(binary, d, a, project([block(0, 3, mapping="byte")]), error="AmbiguousMemory")
    report(binary, d, a, project([{**block(0, 3), "address": "overlay:10"}]), error="IncompatibleAddressSpace")
    report(binary, d, a, {**a, "comments": a["comments"] * 2}, error="AmbiguousRecord")

    # Exact totals survive truncation. Sparse changes are never filled in.
    size = 1300
    inputs = project([block(0x1000, size, file_offset=0)])
    result = report(binary, d, inputs, inputs, bytes(size), b"\1\0" * (size // 2))
    assert result["ranges_total"] == 650 and result["ranges_omitted"] == 138, result
    row = result["changes"][0]
    assert row["type"] == "bytes" and row["addresses_total"] == 650 and len(row["ranges"]) == 512, result
    assert row["ranges"][-1] == {"start": "0x13fe", "end": "0x13ff"}, result

    # A dense reference map checks sparse/adjacent layout sweeps in both directions.
    rng = random.Random(407)
    for _ in range(24):
        def sample():
            spans = []
            address = 1
            while address < 40:
                size = rng.randrange(1, 5)
                spans.append(block(address, size, name=rng.choice(("code", "data"))))
                address += size + rng.randrange(4)
            rng.shuffle(spans)
            return spans

        before, after = sample(), sample()
        maps = [{at: r["name"] for r in rows
                 for at in range(int(r["address"], 16), int(r["address"], 16) + r["size"])}
                for rows in (before, after)]
        common = maps[0].keys() & maps[1].keys()
        expected = {"memory_added": maps[1].keys() - maps[0].keys(),
                    "memory_removed": maps[0].keys() - maps[1].keys(),
                    "memory_attributes": {x for x in common if maps[0][x] != maps[1][x]}}
        result = report(binary, d, project(before), project(after))
        assert addresses(result) == {k: v for k, v in expected.items() if v}, result


def check_native_analysis(binary, directory):
    def elf(value):
        code = b"\xb8" + bytes([value]) + b"\0\0\0\xc3"
        ident = b"\x7fELF\x02\x01\x01" + bytes(9)
        header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0x400000, 64,
                             0, 0, 64, 56, 1, 0, 0, 0)
        segment = struct.pack("<IIQQQQQQ", 1, 5, 0x1000, 0x400000, 0x400000, len(code),
                              len(code), 0x1000)
        return (header + segment).ljust(0x1000, b"\0") + code

    image = directory / "fixture.elf"
    before, after = elf(1), elf(2)
    analyzed = []
    for data in (before, after):
        image.write_bytes(data)
        analyzed.append(subprocess.check_output([binary, "analyze", image], timeout=30))
    result = report(binary, directory, *analyzed, before, after)
    assert result["compared_bytes"] == 6 and addresses(result) == {"bytes": {0x400001}}, result


def check_xml_import(binary, directory):
    xml = """<PROGRAM NAME="fixture" EXE_FORMAT="Raw Binary" IMAGE_BASE="6000">
      <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:windows" ENDIAN="little"/>
      <MEMORY_MAP><MEMORY_SECTION NAME="data" START_ADDR="6000" LENGTH="0x10" PERMISSIONS="rw">
        <MEMORY_CONTENTS FILE_NAME="memory.input" FILE_OFFSET="0x1" START_ADDR="6004" LENGTH="0x3"/>
      </MEMORY_SECTION></MEMORY_MAP>
      <COMMENTS><COMMENT ADDRESS="6001" TYPE="pre">{text}</COMMENT></COMMENTS>
      <BOOKMARKS><BOOKMARK ADDRESS="6002" TYPE="Note" CATEGORY="checks" DESCRIPTION="same"/></BOOKMARKS>
      <SYMBOL_TABLE><SYMBOL ADDRESS="6003" NAME="marker" TYPE="global" PRIMARY="y"/></SYMBOL_TABLE>
    </PROGRAM>"""
    source, sidecar = directory / "fixture.xml", directory / "memory.input"
    inputs = [(b"Xabc", "base"), (b"Xadc", "target")]
    imported = []
    for data, label in inputs:
        sidecar.write_bytes(data)
        source.write_text(xml.format(text=label))
        imported.append(subprocess.check_output([binary, "import-xml", source, sidecar], timeout=30))
    result = report(binary, directory, *imported, *(x[0] for x in inputs))
    assert addresses(result) == {"comments": {0x6001}, "bytes": {0x6005}}, result


def check_annotations(binary, directory):
    records = [{"address": "0x1002", "details": {"name": "test", "flags": [False, True]}},
               {"address": "0x1005", "text": "other"}]
    before = project([block(0x1000, 16)],
                     functions=[{"address": "0x1000", "name": "demo", "annotations": records}])
    after = copy.deepcopy(before)
    after["functions"][0]["annotations"] = [
        {"details": {"flags": [False, True], "name": "test"}, "address": "0x00001002"},
        {"address": "0x1005", "text": "edited"},
    ]
    result = report(binary, directory, before, after)
    assert addresses(result) == {"annotations": {0x1005}}, result
    malformed = json.dumps(after).replace('"name": "test"', '"name": "test", "name": "duplicate"').encode()
    report(binary, directory, before, malformed, error="InvalidProject")


ORACLE = """
import java.io.File;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramDiff;
import ghidra.program.util.ProgramDiffFilter;
import ghidra.util.task.TaskMonitor;

public class ProgramDiffOracle {
    static final TaskMonitor MONITOR = TaskMonitor.DUMMY;

    static Address address(ProgramDB p, long offset) {
        return p.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    static ProgramDB fixture(Object owner, boolean target) throws Exception {
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        var p = new ProgramDB(target ? "target" : "base", language, language.getDefaultCompilerSpec(), owner);
        int tx = p.startTransaction("fixture");
        try {
            var memory = p.getMemory();
            memory.createInitializedBlock("code", address(p, 0x1000), target ? 10 : 8, (byte) 0, MONITOR, false);
            if (target) {
                memory.setBytes(address(p, 0x1001), new byte[] {1, 1});
                memory.createInitializedBlock("data", address(p, 0x2000), 2, (byte) 0, MONITOR, false);
            } else {
                memory.createUninitializedBlock("data", address(p, 0x2000), 2, false);
            }
            p.getListing().setComment(address(p, 0x1004), CommentType.PRE, target ? "target" : "base");
            p.getSymbolTable().createLabel(address(p, 0x1005), target ? "updated" : "original", SourceType.USER_DEFINED);
            p.getBookmarkManager().setBookmark(address(p, 0x1006), "Note", "check", target ? "target" : "base");
        } finally {
            p.endTransaction(tx, true);
        }
        return p;
    }

    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        if (!Application.getApplicationVersion().equals("12.0.3")) {
            throw new IllegalStateException("Expected Ghidra 12.0.3");
        }
        Object owner = new Object();
        var base = fixture(owner, false);
        var target = fixture(owner, true);
        try {
            var diff = new ProgramDiff(base, target);
            String[] names = {"bytes", "comments", "symbols", "bookmarks"};
            int[] filters = {ProgramDiffFilter.BYTE_DIFFS, ProgramDiffFilter.COMMENT_DIFFS,
                ProgramDiffFilter.SYMBOL_DIFFS, ProgramDiffFilter.BOOKMARK_DIFFS};
            for (int i = 0; i < filters.length; i++) {
                var changes = diff.getDifferences(new ProgramDiffFilter(filters[i]), MONITOR);
                var iter = changes.getAddresses(true);
                while (iter.hasNext()) {
                    System.out.println("DIFF " + names[i] + " " + iter.next().getOffset());
                }
            }
        } finally {
            target.release(owner);
            base.release(owner);
        }
    }
}
"""


def check_ghidra(binary, directory, ghidra, java):
    paths = sorted((ghidra / "Ghidra").rglob("*.jar"))
    assert paths, ghidra
    script = directory / "ProgramDiffOracle.java"
    script.write_text(ORACLE)
    for folder in ("home", "java-tmp"):
        (directory / folder).mkdir()
    settings = {**os.environ, "XDG_CONFIG_HOME": str(directory / "home"),
                "XDG_CACHE_HOME": str(directory / "home"), "XDG_DATA_HOME": str(directory / "home")}
    with slot("ghidra"):
        run = subprocess.run([java, f"-Duser.home={directory / 'home'}",
                              f"-Djava.io.tmpdir={directory / 'java-tmp'}",
                              "-Djava.awt.headless=true", "--class-path", os.pathsep.join(map(str, paths)),
                              str(script), str(ghidra)], cwd=directory, env=settings,
                             text=True, capture_output=True, timeout=120)
    assert run.returncode == 0, run.stdout + run.stderr
    observed = {}
    for line in run.stdout.splitlines():
        if line.startswith("DIFF "):
            _, kind, address = line.split()
            observed.setdefault(kind, set()).add(int(address))
    own = addresses(report(binary, directory, *fixture()))
    expected = {k: own[k] for k in ("comments", "symbols", "bookmarks")}
    expected["bytes"] = own["bytes"] | own["memory_added"] | own["initialized"]
    assert observed == expected, (observed, expected)
    print("Ghidra 12.0.3 ProgramDiff matched bytes (including memory extent and initialization), comments, symbols, and bookmarks")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--ghidra", type=Path, help="optional path to installed Ghidra 12.0.3")
    parser.add_argument("--java", default="java", help="Java 21+ executable for the optional oracle")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="program-diff-") as directory:
        d = Path(directory)
        check(args.binary.resolve(), d)
        check_native_analysis(args.binary.resolve(), d)
        check_xml_import(args.binary.resolve(), d)
        check_annotations(args.binary.resolve(), d)
        print("Program Diff fixture, refusal, range limit, and layout checks passed")
        if args.ghidra:
            check_ghidra(args.binary.resolve(), d, args.ghidra.resolve(), args.java)


if __name__ == "__main__":
    main()
