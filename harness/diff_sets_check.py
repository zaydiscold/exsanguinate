"""Exercise opt-in Program Diff sets and compare equivalent fixtures with Ghidra."""
import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from program_diff_check import addresses, block, project  # noqa: E402
from slot import slot  # noqa: E402


def diff(binary, directory, before, after, *, sets=True, sidecars=None, error=None):
    args = [binary, "diff", *(["--sets"] if sets else [])]
    files = [("base.json", before), ("target.json", after)]
    if sidecars is not None:
        files.extend(zip(("base.bytes", "target.bytes"), sidecars))
    for name, data in files:
        path = directory / name
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        args.append(path)
    run = subprocess.run(args, capture_output=True, timeout=30)
    if error:
        assert run.returncode and not run.stdout and error.encode() in run.stderr, run
        return None
    assert run.returncode == 0 and not run.stderr, run
    value = json.loads(run.stdout)
    assert value["bloodwork_program_diff"] == 1, value
    assert value["ranges_total"] == sum(row["ranges_total"] for row in value["changes"]), value
    assert value["ranges_omitted"] == sum(row["ranges_total"] - len(row["ranges"])
                                         for row in value["changes"]), value
    for row in value["changes"]:
        spans = [(int(r["start"], 16), int(r["end"], 16)) for r in row["ranges"]]
        assert all(start < end for start, end in spans), row
        assert all(left[1] < right[0] for left, right in zip(spans, spans[1:])), row
        if len(spans) == row["ranges_total"]:
            assert row["addresses_total"] == sum(end - start for start, end in spans), row
    return value


def fixture_xml(target):
    refs = [(0x1000, 0x1031 if target else 0x1030), (0x1060, 0x1032)]
    if target:
        refs.append((0x1001, 0x1030))
    references = "".join(f'<MEMORY_REFERENCE ADDRESS="{at:x}" TO_ADDRESS="{to:x}" PRIMARY="y"/>'
                         for at, to in refs)
    size, typ = (4, "dword") if target else (2, "word")
    other_data = 0x104A if target else 0x1048
    other_function = 0x1080 if target else 0x1070
    end = 0x1062 if target else 0x1061
    extra_block = '<MEMORY_SECTION NAME="extra" START_ADDR="1200" LENGTH="0x4" PERMISSIONS="rw"/>' if target else ""
    extra_data = '<DEFINED_DATA ADDRESS="1200" DATATYPE="word" SIZE="2"/>' if target else ""
    return f"""<PROGRAM NAME="fixture" EXE_FORMAT="Raw Binary" IMAGE_BASE="1000">
      <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:windows" ENDIAN="little"/>
      <MEMORY_MAP><MEMORY_SECTION NAME="mem" START_ADDR="1000" LENGTH="0x100"
                                 PERMISSIONS="rwx"/>{extra_block}</MEMORY_MAP>
      <DATA>
        <DEFINED_DATA ADDRESS="1040" DATATYPE="{typ}" SIZE="{size}"/>
        <DEFINED_DATA ADDRESS="{other_data:x}" DATATYPE="word" SIZE="0x2"/>
        {extra_data}
      </DATA>
      <FUNCTIONS>
        <FUNCTION ENTRY_POINT="1060" NAME="worker"><ADDRESS_RANGE START="1060" END="{end:x}"/></FUNCTION>
        <FUNCTION ENTRY_POINT="{other_function:x}" NAME="other">
          <ADDRESS_RANGE START="{other_function:x}" END="{other_function:x}"/>
        </FUNCTION>
      </FUNCTIONS>
      <MARKUP>
        {references}
        <EQUATE_REFERENCE ADDRESS="1010" OPERAND_INDEX="0x0" NAME="{'NEW' if target else 'OLD'}" VALUE="0x1"/>
        {'' if target else '<EQUATE_REFERENCE ADDRESS="1014" OPERAND_INDEX="0" NAME="TWO" VALUE="2"/>'}
        <EQUATE_REFERENCE ADDRESS="1018" OPERAND_INDEX="0x0" NAME="SAME" VALUE="0x3"/>
      </MARKUP>
    </PROGRAM>"""


EXPECTED = {
    "references": {0x1000, 0x1001},
    "equates": {0x1010, 0x1014},
    "defined_data": set(range(0x1040, 0x1044)) | set(range(0x1048, 0x104C)),
    "functions": {0x1060, 0x1070, 0x1080},
}


def check_import(binary, directory):
    projects = []
    path = directory / "fixture.xml"
    for target in (False, True):
        path.write_text(fixture_xml(target))
        projects.append(json.loads(subprocess.check_output([binary, "import-xml", path], timeout=30)))
    assert projects[0]["functions"][0]["references"] == [projects[0]["references"][1]]
    legacy = addresses(diff(binary, directory, *projects, sets=False))
    assert legacy == {"symbols": {0x1070, 0x1080}, "memory_added": set(range(0x1200, 0x1204))}, legacy
    assert addresses(diff(binary, directory, *projects)) == legacy | EXPECTED
    reverse = {"symbols": legacy["symbols"], "memory_removed": legacy["memory_added"]}
    assert addresses(diff(binary, directory, *reversed(projects))) == reverse | EXPECTED
    assert not diff(binary, directory, projects[0], projects[0])["changes"]


def check_native(binary, directory):
    entry = 0x400000
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, entry, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    source = directory / "fixture.elf"
    images = []
    projects = []
    for displacement in (8, 9):
        # mov eax, dword ptr [rip + displacement]; ret
        code = b"\x8b\x05" + struct.pack("<i", displacement) + b"\xc3" + bytes(24)
        segment = struct.pack("<IIQQQQQQ", 1, 5, 0x1000, entry, entry, len(code), len(code), 0x1000)
        image = (header + segment).ljust(0x1000, b"\0") + code
        images.append(image)
        source.write_bytes(image)
        projects.append(subprocess.check_output([binary, "analyze", source], timeout=30))
    assert addresses(diff(binary, directory, *projects, sidecars=images)) == {
        "references": {entry}, "bytes": {entry + 2},
    }
    assert addresses(diff(binary, directory, *projects)) == {"references": {entry}}


def check_saved_fields(binary, directory):
    ref = dict(at="0x1010", to="ram:001030", kind="memory", operand_index="0x1", primary="y",
               base_address="0x1028", user_defined="y")
    equate = dict(kind="equate_reference", address="0x1020", name="MASK", value="-1", operand_index="0")
    data = dict(address="0x1040", size="0x4", datatype="record", datatype_namespace="/types",
                children=[dict(kind="display_settings", endian="big"), dict(kind="typeinfo_cmt", text="a")])
    fn = dict(address="0x1000", name="demo", ranges=[dict(start="0x1000", end="0x1011"),
                                                    dict(start="0x1018", end="0x1020")],
              end="0x1020", references=[ref], stack_frame={"param_offset": "0x8", "return_addr_size": "0x8"})
    before = project([block(0x1000, 0x100, file_offset=0)], functions=[fn], references=[ref],
                     markup=[equate], defined_data=[data], symbols=[])
    same = copy.deepcopy(before)
    new_ref = dict(at=0x1010, to=0x1030, kind="memory", operand=1, primary=True, offset="8", source="ANALYSIS")
    same["references"] = [dict(new_ref, symbol_id="42"),
                          dict(at="0x1011", to="0x1012", kind="fallthrough", type_id=0)]
    same["functions"][0]["references"] = []
    same["functions"][0]["ranges"] = [dict(start=0x1018, end=0x1020), dict(start=0x1008, end=0x1011),
                                      dict(start=0x1000, end=0x1008)]
    same["functions"][0]["stack_frame"] = {"return_addr_size": "0x8", "param_offset": "0x8"}
    same["markup"][0].update(operand_index="0x0", value="0xffffffffffffffff")
    same["defined_data"][0].update(size=4, value="changed bytes only")
    same["defined_data"][0]["children"] = [dict(kind="typeinfo_cmt", text="b"),
                                          dict(kind="display_setting", endian="big")]
    assert not diff(binary, directory, before, same)["changes"]

    after = copy.deepcopy(same)
    after["references"][0]["primary"] = False
    after["references"].extend([dict(new_ref, at=0x1011, operand=2), dict(new_ref, at=0x3000)])
    after["markup"][0]["operand_index"] = "0x1"
    after["defined_data"][0]["children"][1]["endian"] = "little"
    after["functions"][0]["stack_frame"]["param_offset"] = "0x10"
    expected = {"references": {0x1010, 0x1011}, "equates": {0x1020},
                "defined_data": set(range(0x1040, 0x1044)), "functions": {0x1000}}
    right = b"\1" + bytes(255)
    assert addresses(diff(binary, directory, before, after, sidecars=(bytes(256), right))) == (
        expected | {"bytes": {0x1000}}
    )
    assert addresses(diff(binary, directory, before, after)) == expected
    assert not diff(binary, directory, before, after, sets=False)["changes"]

    # Distinguish multiple operands at a single site after removing a mirrored row.
    multi = copy.deepcopy(same)
    multi["references"].append(dict(new_ref, operand=2))
    assert addresses(diff(binary, directory, same, multi)) == {"references": {0x1010}}

    # A reference site must remain in memory of the same known initialization state.
    left = project([block(0x1000, 0x100, initialized=False)])
    right = project([block(0x1000, 0x100, initialized=True)], references=[ref])
    assert set(addresses(diff(binary, directory, left, right))) == {"initialized"}

    bad = {**after, "defined_data": [data, data]}
    diff(binary, directory, before, bad, error="AmbiguousRecord")
    assert not diff(binary, directory, before, bad, sets=False)["changes"]
    bad = {**after, "references": [dict(new_ref, operand_index="0x3")]}
    diff(binary, directory, before, bad, error="AmbiguousRecord")
    bad = {**after, "defined_data": [dict(data, address="0xfffffffffffffffe")]}
    diff(binary, directory, before, bad, error="IncompatibleAddressSpace")
    bad = {**after, "functions": [dict(fn, end="0x1030")]}
    diff(binary, directory, before, bad, error="AmbiguousRecord")

    size = 1040
    start = 0x2000
    base = project([block(start, size)])
    target = {**base, "markup": [dict(equate, address=at) for at in range(start, start + size, 2)]}
    result = diff(binary, directory, base, target)
    row, = result["changes"]
    assert row["type"] == "equates" and row["ranges_total"] == row["addresses_total"] == 520, result
    assert len(row["ranges"]) == 512 and result["ranges_omitted"] == 8, result


ORACLE = """
import java.io.File;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramDiff;
import ghidra.program.util.ProgramDiffFilter;
import ghidra.util.task.TaskMonitor;

public class DiffSetsOracle {
    static final TaskMonitor MONITOR = TaskMonitor.DUMMY;

    static Address at(ProgramDB p, long offset) {
        return p.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    static void reference(ProgramDB p, long from, long to) throws Exception {
        var manager = p.getReferenceManager();
        var ref = manager.addMemoryReference(at(p, from), at(p, to), RefType.DATA, SourceType.USER_DEFINED, -1);
        manager.setPrimary(ref, true);
    }

    static void function(ProgramDB p, String name, long start, long end) throws Exception {
        p.getFunctionManager().createFunction(name, at(p, start), new AddressSet(at(p, start), at(p, end)),
            SourceType.USER_DEFINED);
    }

    static ProgramDB fixture(Object owner, boolean target) throws Exception {
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        var p = new ProgramDB(target ? "target" : "base", language, language.getDefaultCompilerSpec(), owner);
        int tx = p.startTransaction("fixture");
        try {
            p.getMemory().createInitializedBlock("mem", at(p, 0x1000), 0x100, (byte) 0, MONITOR, false);
            var listing = p.getListing();
            for (long site : new long[] {0x1000, 0x1001, 0x1010, 0x1014, 0x1018}) {
                listing.createData(at(p, site), ByteDataType.dataType);
            }
            reference(p, 0x1000, target ? 0x1031 : 0x1030);
            if (target) reference(p, 0x1001, 0x1030);
            reference(p, 0x1060, 0x1032);
            var eq = p.getEquateTable();
            eq.createEquate(target ? "NEW" : "OLD", 1).addReference(at(p, 0x1010), 0);
            if (!target) eq.createEquate("TWO", 2).addReference(at(p, 0x1014), 0);
            eq.createEquate("SAME", 3).addReference(at(p, 0x1018), 0);
            listing.createData(at(p, 0x1040), target ? DWordDataType.dataType : WordDataType.dataType);
            listing.createData(at(p, target ? 0x104a : 0x1048), WordDataType.dataType);
            if (target) {
                p.getMemory().createInitializedBlock("extra", at(p, 0x1200), 4, (byte) 0, MONITOR, false);
                listing.createData(at(p, 0x1200), WordDataType.dataType);
            }
            function(p, "worker", 0x1060, target ? 0x1062 : 0x1061);
            long other = target ? 0x1080 : 0x1070;
            function(p, "other", other, other);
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
        var before = fixture(owner, false);
        var after = fixture(owner, true);
        try {
            before.saveToPackedFile(new File(args[1], "base.gzf"), MONITOR);
            after.saveToPackedFile(new File(args[1], "target.gzf"), MONITOR);
            var diff = new ProgramDiff(before, after);
            String[] names = {"references", "equates", "defined_data", "functions"};
            int[] filters = {ProgramDiffFilter.REFERENCE_DIFFS, ProgramDiffFilter.EQUATE_DIFFS,
                ProgramDiffFilter.CODE_UNIT_DIFFS, ProgramDiffFilter.FUNCTION_DIFFS};
            for (int i = 0; i < filters.length; i++) {
                var result = diff.getDifferences(new ProgramDiffFilter(filters[i]), MONITOR);
                var addresses = result.getAddresses(true);
                while (addresses.hasNext()) {
                    System.out.println("DIFF " + names[i] + " " + addresses.next().getOffset());
                }
            }
        } finally {
            after.release(owner);
            before.release(owner);
        }
    }
}
"""


def check_ghidra(binary, directory, ghidra, java):
    jars = sorted((ghidra / "Ghidra").rglob("*.jar"))
    assert jars, ghidra
    script = directory / "DiffSetsOracle.java"
    script.write_text(ORACLE)
    home, tmp = directory / "home", directory / "java-tmp"
    home.mkdir()
    tmp.mkdir()
    settings = {**os.environ, **{key: str(home) for key in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")}}
    with slot("ghidra"):
        run = subprocess.run([java, f"-Duser.home={home}", f"-Djava.io.tmpdir={tmp}", "-Djava.awt.headless=true",
                              "--class-path", os.pathsep.join(map(str, jars)), str(script), str(ghidra), str(directory)],
                             cwd=directory, env=settings, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout + run.stderr
    observed = {}
    for line in run.stdout.splitlines():
        if line.startswith("DIFF "):
            _, kind, address = line.split()
            observed.setdefault(kind, set()).add(int(address))
    assert observed == EXPECTED, (observed, EXPECTED)
    print("Ghidra 12.0.3 matched reference, equate, defined-data, and function address sets")

    projects = [subprocess.check_output([binary, "import-gzf", directory / name], timeout=30)
                for name in ("base.gzf", "target.gzf")]
    packed = addresses(diff(binary, directory, *projects))
    assert {k: packed[k] for k in ("references", "functions")} == {
        k: observed[k] for k in ("references", "functions")
    }, packed
    assert set(packed) <= {"references", "functions", "symbols", "memory_added"}, packed
    print("Packed Ghidra projects matched the reference and function address sets")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--ghidra", type=Path)
    parser.add_argument("--java", default="java")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diff-sets-") as tmp:
        directory = Path(tmp)
        binary = args.binary.resolve()
        check_import(binary, directory)
        check_saved_fields(binary, directory)
        check_native(binary, directory)
        print("Opt-in diff sets, XML import, native analysis, preserved defaults, rejection, and range limits passed")
        if args.ghidra:
            check_ghidra(binary, directory, args.ghidra.resolve(), args.java)


if __name__ == "__main__":
    main()
