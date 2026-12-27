"""Check native cross-archive layout comparisons against Ghidra's DTM API."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from slot import slot

DEFAULT_GHIDRA = Path("/Applications/ghidra_12.0.3/Ghidra")
REFERENCE = """
import com.google.gson.Gson;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

public class TypeDiffFixture {
    private static final CategoryPath FIXTURE = new CategoryPath("/fixture");
    private static final CategoryPath OTHER = new CategoryPath("/other");

    private static StructureDataType token(FileDataTypeManager dtm, CategoryPath category) {
        var t = new StructureDataType(category, "Token", 0, dtm);
        t.setPackingEnabled(true);
        t.add(UnsignedIntegerDataType.dataType, "value", null);
        return t;
    }

    private static StructureDataType packet(FileDataTypeManager dtm, CategoryPath category,
                                             boolean wide) throws Exception {
        var t = new StructureDataType(category, "Packet", 0, dtm);
        t.setPackingEnabled(true);
        t.add(UnsignedCharDataType.dataType, "tag", null);
        var target = token(dtm, new CategoryPath("/shared"));
        t.add(new PointerDataType(target, dtm), "next", null);
        var token = token(dtm, new CategoryPath(wide ? "/right" : "/left"));
        t.add(token, "token", null);
        t.addBitField(UnsignedIntegerDataType.dataType, wide ? 4 : 3, "flag", null);
        t.add(UnsignedCharDataType.dataType, wide ? "added" : "removed", null);
        return t;
    }

    private static void create(Path path, boolean wide, boolean duplicate, CategoryPath category)
            throws Exception {
        var dtm = FileDataTypeManager.createFileArchive(path.toFile(),
            new LanguageID(wide ? "x86:LE:64:default" : "x86:LE:32:default"),
            new CompilerSpecID("gcc"));
        try {
            var tx = dtm.startTransaction("fixtures");
            try {
                // Change built-in allocation order to exercise reference IDs across archives.
                if (wide) dtm.addDataType(UnsignedIntegerDataType.dataType,
                    DataTypeConflictHandler.DEFAULT_HANDLER);
                var p = dtm.addDataType(packet(dtm, category, wide), DataTypeConflictHandler.DEFAULT_HANDLER);
                dtm.addDataType(new TypedefDataType(category, "PacketAlias", p, dtm),
                    DataTypeConflictHandler.DEFAULT_HANDLER);
                if (duplicate) dtm.addDataType(packet(dtm, OTHER, wide),
                    DataTypeConflictHandler.DEFAULT_HANDLER);
                dtm.addDataType(token(dtm, FIXTURE), DataTypeConflictHandler.DEFAULT_HANDLER);
                var pointers = new StructureDataType(FIXTURE, "PointerShape", 0, dtm);
                pointers.setPackingEnabled(true);
                var inner = new PointerDataType(UnsignedIntegerDataType.dataType, wide ? 8 : 4, dtm);
                pointers.add(new PointerDataType(inner, 8, dtm), "nested", null);
                dtm.addDataType(pointers, DataTypeConflictHandler.DEFAULT_HANDLER);
                Composite flip = wide ? new UnionDataType(FIXTURE, "KindFlip", dtm)
                    : new StructureDataType(FIXTURE, "KindFlip", 0, dtm);
                flip.add(UnsignedIntegerDataType.dataType, "value", null);
                dtm.addDataType(flip, DataTypeConflictHandler.DEFAULT_HANDLER);
            } finally {
                dtm.endTransaction(tx, true);
            }
            dtm.save();
        } finally {
            dtm.close();
        }
    }

    private static void read(Path path, String type) throws Exception {
        var dtm = FileDataTypeManager.openFileArchive(path.toFile(), false);
        try {
            var t = (Composite) dtm.getDataType(type);
            var fields = new ArrayList<Map<String, Object>>();
            for (var f : t.getDefinedComponents()) {
                var row = new LinkedHashMap<String, Object>();
                row.put("name", f.getFieldName());
                row.put("ordinal", f.getOrdinal());
                row.put("offset", f.getOffset());
                row.put("length", f.getLength());
                if (f.getDataType() instanceof BitFieldDataType bit) {
                    row.put("bit_offset", bit.getBitOffset());
                    row.put("bit_size", bit.getDeclaredBitSize());
                }
                fields.add(row);
            }
            var data = Map.of("archive", path.getFileName().toString(), "path", t.getPathName(),
                "size", t.getLength(), "alignment", t.getAlignment(), "members", fields);
            System.out.println("TYPE_DIFF " + new Gson().toJson(data));
        } finally {
            dtm.close();
        }
    }

    public static void main(String[] args) throws Exception {
        var ghidra = Path.of(args[0]);
        var work = Path.of(args[1]);
        var config = new HeadlessGhidraApplicationConfiguration();
        Application.initializeApplication(new GhidraApplicationLayout(ghidra.toFile()), config);
        var narrow = work.resolve("ilp32.gdt");
        var wide = work.resolve("lp64.gdt");
        create(narrow, false, false, FIXTURE);
        create(wide, true, false, FIXTURE);
        create(work.resolve("ambiguous.gdt"), true, true, FIXTURE);
        create(work.resolve("alien.gdt"), false, false, OTHER);
        read(narrow, "/fixture/Packet");
        read(wide, "/fixture/Packet");
        read(narrow, "/fixture/Token");
        read(wide, "/fixture/Token");
    }
}
"""


def run(binary, name, *archives, expected=0):
    args = [binary, "type-diff", name, *archives]
    result = subprocess.run(args, capture_output=True, text=True, timeout=45)
    assert result.returncode == expected, (args, result.returncode, result.stderr)
    if expected:
        assert not result.stdout and result.stderr, result
        return None
    return json.loads(result.stdout)


def states(report):
    return [a["status"] for a in report["archives"]]


def comparisons(report):
    return [pair["status"] for pair in report["comparisons"]]


def installed(binary, ghidra, work):
    base = ghidra / "Features/Base/data"
    rust = base / "typeinfo/rust/rust-common.gdt"
    emu = base / "pcodetest/EmuTesting.gdt"
    generic = base / "typeinfo/generic/generic_clib.gdt"
    windows = [base / f"typeinfo/win32/windows_vs12_{bits}.gdt" for bits in (32, 64)]
    report = run(binary, "/rust-common-types.h/String", rust, emu, generic)
    assert states(report) == ["exact", "missing", "missing"] and not report["comparisons"], report
    layout = report["archives"][0]["layout"]
    assert layout["definition"]["size"] == 24, layout
    assert [(f["name"], f["offset"], f["length"]) for f in layout["members"]] == [
        ("data_ptr", 0, 8), ("size", 8, 8), ("capacity", 16, 8),
    ], layout

    report = run(binary, "sockaddr_in", *windows)
    assert states(report) == ["ambiguous", "ambiguous"] and not report["comparisons"], report
    assert all([m["path"] for m in a["matches"]] ==
               ["/winsock.h/sockaddr_in", "/ws2def.h/sockaddr_in"]
               for a in report["archives"]), report
    qualified = run(binary, "/pthreadtypes.h/pthread_attr_t", generic, emu)
    assert states(qualified) == ["exact", "missing"], qualified
    assert [(f["name"], f["offset"], f["length"])
            for f in qualified["archives"][0]["layout"]["members"]] == [
        ("__size", 0, 36), ("__align", 0, 4),
    ], qualified

    cross = run(binary, "_LIST_ENTRY", *windows)
    assert states(cross) == ["exact", "exact"], cross
    assert comparisons(cross) == ["different"], cross
    left, right = (a["layout"] for a in cross["archives"])
    assert [layout["definition"]["size"] for layout in (left, right)] == [8, 16], cross
    assert [[(m["offset"], m["length"]) for m in layout["members"]]
            for layout in (left, right)] == [[(0, 4), (4, 4)], [(0, 8), (8, 8)]], cross

    if ghidra.resolve() == DEFAULT_GHIDRA.resolve():
        basename = run(binary, "_LIST_ENTRY", *(p.name for p in windows))
        assert basename == cross, basename
    assert states(run(binary, "type_diff_missing", rust, emu)) == ["missing", "missing"]
    bad = work / "bad.gdt"
    bad.write_bytes(b"truncated")
    run(binary, "String", rust, bad, expected=2)
    run(binary, "String", rust, rust, expected=2)
    same_file = work / "rust-alias.gdt"
    same_file.symlink_to(rust)
    run(binary, "String", rust, same_file, expected=2)
    run(binary, "String", rust, work / "missing.gdt", expected=2)
    run(binary, "String", rust, expected=2)
    all_archives = sorted(base.rglob("*.gdt"))
    assert len(all_archives) == 16, all_archives
    all_report = run(binary, "/rust-common-types.h/String", *all_archives)
    assert states(all_report).count("exact") == 1 and states(all_report).count("missing") == 15
    assert [Path(a["archive"]) for a in all_report["archives"]] == all_archives
    run(binary, "String", *all_archives, bad, expected=2)
    print("All 16 installed archives passed search, including Windows 32/64-bit layouts, "
          "ambiguous and qualified names, basename resolution and error cases")


def ghidra_fixture(ghidra, work):
    source = work / "TypeDiffFixture.java"
    source.write_text(REFERENCE)
    jars = sorted(ghidra.glob("*/*/lib/*.jar"))
    assert jars, f"No Ghidra JARs in {ghidra}"
    cp = os.pathsep.join(map(str, [work, *jars]))
    with slot("ghidra"):
        subprocess.run(["javac", "-proc:none", "-cp", cp, "-d", work, source],
                       timeout=60, check=True)
        output = subprocess.run(
            ["java", "-Djava.awt.headless=true", f"-Djava.io.tmpdir={work}",
             f"-Duser.home={work}", "-cp", cp, "TypeDiffFixture", ghidra.parent, work],
            timeout=120, check=True, stdout=subprocess.PIPE, text=True,
        ).stdout
    prefix = "TYPE_DIFF "
    rows = [json.loads(line[len(prefix):]) for line in output.splitlines() if line.startswith(prefix)]
    assert len(rows) == 4, output
    return {(r["archive"], r["path"]): r for r in rows}


def fixture(binary, ghidra, work):
    reference = ghidra_fixture(ghidra, work)
    narrow, wide, ambiguous, alien = (work / (name + ".gdt")
                                      for name in ("ilp32", "lp64", "ambiguous", "alien"))
    paths = (narrow, wide, ambiguous, alien)
    metadata = [(p.stat().st_size, p.stat().st_mtime_ns) for p in paths]

    scoped = run(binary, "/fixture/Packet", *paths)
    assert states(scoped) == ["exact", "exact", "exact", "missing"], scoped
    assert comparisons(scoped) == ["different", "different", "same-layout"], scoped
    layouts = [a["layout"] for a in scoped["archives"][:2]]
    for path, layout in zip(paths, layouts):
        ref = reference[path.name, "/fixture/Packet"]
        assert all(layout["definition"][k] == ref[k] for k in ("path", "size", "alignment")), (layout, ref)
        actual = [{k: v for k, v in m.items() if k not in ("type", "type_identity")}
                  for m in layout["members"]]
        assert actual == ref["members"], (actual, ref["members"])

    pair = scoped["comparisons"][0]
    assert pair["size_changed"] and pair["alignment_changed"], pair
    by_left = {left["name"]: left for left in layouts[0]["members"]}
    by_right = {right["name"]: right for right in layouts[1]["members"]}
    assert by_left["token"]["length"] == by_right["token"]["length"] == 4
    assert by_left["token"]["type"] == by_right["token"]["type"] == "Token"
    assert by_left["token"]["type_identity"] == ["struct", "/left", "Token"]
    assert by_right["token"]["type_identity"] == ["struct", "/right", "Token"]

    changes = {(layouts[0]["members"][m["left"]]["name"] if m["left"] is not None else None,
                layouts[1]["members"][m["right"]]["name"] if m["right"] is not None else None):
               m for m in pair["members"]}
    assert "type" in changes["token", "token"]["changes"], changes
    assert "bits" in changes["flag", "flag"]["changes"], changes
    assert set(changes["next", "next"]["changes"]) == {"offset", "length"}, changes
    assert changes["removed", None]["status"] == "removed", changes
    assert changes[None, "added"]["status"] == "added", changes

    unscoped = run(binary, "Packet", *paths)
    assert states(unscoped) == ["exact", "exact", "ambiguous", "exact"], unscoped
    assert comparisons(unscoped) == ["different", "different-path", "different-path"], unscoped
    assert [m["path"] for m in unscoped["archives"][2]["matches"]] == [
        "/fixture/Packet", "/other/Packet",
    ], unscoped

    alias = run(binary, "PacketAlias", narrow, wide)
    assert comparisons(alias) == ["different"], alias
    assert all(a["matches"][0]["kind"] == "typedef" and
               a["layout"]["definition"]["path"] == "/fixture/Packet" for a in alias["archives"]), alias
    flat = run(binary, "/fixture/Token", narrow, wide)
    assert comparisons(flat) == ["same-layout"] and not flat["comparisons"][0]["members"], flat
    for a, path in zip(flat["archives"], paths):
        ref = reference[path.name, "/fixture/Token"]
        assert all(a["layout"]["definition"][k] == ref[k] for k in ("path", "size", "alignment"))
    pointers = run(binary, "PointerShape", narrow, wide)
    assert comparisons(pointers) == ["different"], pointers
    pointer_fields = [a["layout"]["members"][0] for a in pointers["archives"]]
    assert [m["length"] for m in pointer_fields] == [8, 8], pointers
    assert [m["type_identity"][:4] for m in pointer_fields] == [
        ["pointer", "8", "pointer", "4"], ["pointer", "8", "pointer", "8"],
    ], pointers
    assert pointers["comparisons"][0]["members"][0]["changes"] == ["type"], pointers
    flip = run(binary, "KindFlip", narrow, wide)
    assert comparisons(flip) == ["different-kind"], flip
    assert metadata == [(p.stat().st_size, p.stat().st_mtime_ns) for p in paths]
    print("Ghidra reopened ILP32 and LP64 archives and verified record layouts, namespace "
          "collisions, same-sized member types, typedefs, bitfields, additions and removals")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--ghidra", type=Path, default=DEFAULT_GHIDRA)
    parser.add_argument("--installed-only", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="exsanguinate-type-diff-") as tmp:
        work = Path(tmp)
        installed(args.binary.resolve(), args.ghidra.resolve(), work)
        if not args.installed_only:
            fixture(args.binary.resolve(), args.ghidra.resolve(), work)


if __name__ == "__main__":
    main()
