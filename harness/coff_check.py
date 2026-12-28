"""Compare native Windows COFF metadata against llvm-readobj on local fixtures."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory


SOURCE = """\
extern int external_function(int);
extern int external_data;
int exported_global = 17;
int uninitialized_global[4];
__declspec(selectany) int comdat_fixture_value = 19;
__declspec(allocate(".fixture_very_long_section")) int long_named_storage = 23;
int implementation(void) { return 29; }
int optional_function(void) __attribute__((weak, alias("implementation")));
int very_long_exported_function(int x) {
    return external_function(x) + external_data + exported_global +
           uninitialized_global[1] + comdat_fixture_value + long_named_storage +
           optional_function();
}
"""

TARGETS = {"i686": "i386", "x86_64": "amd64", "aarch64": "arm64"}
HEADER_FIELDS = {
    "machine": "Machine", "section_count": "SectionCount", "timestamp": "TimeDateStamp",
    "symbol_table_offset": "PointerToSymbolTable", "symbol_record_count": "SymbolCount",
    "optional_header_size": "OptionalHeaderSize", "characteristics": "Characteristics",
    "string_table_size": "StringTableSize",
}
SECTION_FIELDS = {
    "number": "Number", "virtual_size": "VirtualSize", "virtual_address": "VirtualAddress",
    "raw_size": "RawDataSize", "raw_offset": "PointerToRawData",
    "relocation_offset": "PointerToRelocations", "relocation_count_field": "RelocationCount",
    "line_number_offset": "PointerToLineNumbers", "line_number_count": "LineNumberCount",
    "characteristics": "Characteristics",
}
RELOCATION_FIELDS = {"virtual_address": "Offset", "symbol_index": "SymbolIndex", "type": "Type"}
SYMBOL_FIELDS = {
    "value": "Value", "section_number": "Section", "storage_class": "StorageClass",
    "aux_count": "AuxSymbolCount",
}
SECTION_DEFINITION_FIELDS = {
    "length": "Length", "relocation_count": "RelocationCount", "line_number_count": "LineNumberCount",
    "checksum": "Checksum", "section_number": "Number", "selection": "Selection",
}
WEAK_FIELDS = {"fallback_symbol_index": "Linked", "characteristics": "Search"}
COFF_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def run(*args, cwd=None):
    result = subprocess.run(args, cwd=cwd, capture_output=True, encoding="utf-8", timeout=45)
    assert result.returncode == 0, (args, result.returncode, result.stderr)
    return result.stdout


def fields(block, indent):
    return dict(re.findall(rf"^{indent}([A-Za-z]+)(?:: | \[ )(.+)$", block, re.M))


def number(value):
    return int(value.rsplit("(", 1)[-1].rstrip(")"), 0)


def numeric_values(values, keys):
    return {name: number(values[key]) for name, key in keys.items()}


def blocks(text, title, indent):
    return re.findall(rf"^{indent}{title} \{{\n(.*?)^{indent}\}}$", text, re.M | re.S)


def assert_rows(actual, expected, label):
    assert len(actual) == len(expected), (label, len(actual), len(expected))
    for index, (got, want) in enumerate(zip(actual, expected)):
        assert got == want, (label, index, got, want)


def compare(binary, readobj, path, machine_name):
    got = json.loads(run(binary, "coff", path))
    oracle = run(readobj, "--file-header", "--sections", "--symbols",
                 "--relocations", "--expand-relocs", path)
    raw = path.read_bytes()
    header_block, = blocks(oracle, "ImageFileHeader", "")
    header = numeric_values(fields(header_block, "  "), HEADER_FIELDS)
    sym_at = header["symbol_table_offset"]
    count = header["symbol_record_count"]
    header["string_table_offset"] = sym_at + count * 18 if sym_at else 0
    header["machine_name"] = machine_name
    assert got["format"] == "COFF object" and got["header"] == header, (path, got["header"], header)

    relocations = {}
    for group in re.finditer(r"^  Section \((\d+)\) [^\n]* \{\n(.*?)^  \}$", oracle, re.M | re.S):
        relocations[int(group[1])] = [
            numeric_values(fields(reloc, "      "), RELOCATION_FIELDS)
            for reloc in blocks(group[2], "Relocation", "    ")
        ]
    sections = []
    for block in blocks(oracle, "Section", "  "):
        values = fields(block, "    ")
        section = numeric_values(values, SECTION_FIELDS)
        section["name"] = values["Name"].rsplit(" (", 1)[0]
        section["relocations"] = relocations.get(section["number"], [])
        section["relocation_count"] = len(section["relocations"])
        sections.append(section)
    assert_rows(got["sections"], sections, (path, "sections and relocations"))

    symbols = []
    index = 0
    for block in blocks(oracle, "Symbol", "  "):
        values = fields(block, "    ")
        row = numeric_values(values, SYMBOL_FIELDS)
        aux_count = row["aux_count"]
        row.update(index=index, name=values["Name"],
                   type=number(values["BaseType"]) | number(values["ComplexType"]) << 4)
        row["aux_records"] = [raw[sym_at + i * 18:sym_at + (i + 1) * 18].hex()
                              for i in range(index + 1, index + 1 + aux_count)]
        index += 1 + aux_count
        for title, key, keys in (
            ("AuxSectionDef", "section_definition", SECTION_DEFINITION_FIELDS),
            ("AuxWeakExternal", "weak_external", WEAK_FIELDS),
            ("AuxFileRecord", "file_name", None),
        ):
            aux = blocks(block, title, "    ")
            if aux:
                values = fields(aux[0], "      ")
                row[key] = numeric_values(values, keys) if keys else values["FileName"]
        symbols.append(row)
    assert index == count, (path, index, count)
    assert_rows(got["symbols"], symbols, (path, "symbols"))
    return got


def replace(raw, at, value):
    return raw[:at] + value + raw[at + len(value):]


def require_rejection(binary, path, reason):
    result = subprocess.run([binary, "coff", path], capture_output=True, timeout=15)
    assert result.returncode == 2 and result.stdout == b"", (
        path, result.returncode, len(result.stdout), result.stderr)
    assert result.stderr.startswith(b"exsanguinate coff:") and reason in result.stderr, (
        path, reason, result.stderr)


def check_rejections(binary, work, raw, model, overflow, overflow_model):
    header = model["header"]
    sym_at = header["symbol_table_offset"]
    section = next(s for s in model["sections"] if s["relocation_count"])
    sec_at = 20 + (section["number"] - 1) * 40
    reloc_at = section["relocation_offset"]
    long_section = next(s for s in model["sections"] if s["name"] == ".fixture_very_long_section")
    long_at = 20 + (long_section["number"] - 1) * 40
    over_at = next(s["relocation_offset"] for s in overflow_model["sections"]
                   if s["relocation_count"] == 65536)

    def u16(value):
        return struct.pack("<H", value)

    def u32(value):
        return struct.pack("<I", value)

    malformed = {
        "truncated-header": (raw[:19], b"invalid COFF header"),
        "truncated-string-table": (raw[:-1], b"invalid or overlapping"),
        "section-table-overrun": (replace(raw, 2, u16(4096)), b"invalid COFF header"),
        "symbol-offset-without-table": (replace(raw, 8, u32(0)), b"invalid COFF header"),
        "symbol-range-overrun": (replace(raw, 12, u32(0xffffffff)), b"invalid or overlapping"),
        "aux-count-overrun": (replace(raw, sym_at + 17, b"\xff"), b"invalid COFF symbol"),
        "reserved-symbol-section": (replace(raw, sym_at + 12, u16(0xff03)), b"invalid COFF symbol"),
        "range-overlap": (replace(raw, sec_at + 20, u32(sym_at)), b"invalid or overlapping"),
        "long-section-offset": (replace(raw, long_at, b"/9999999"), b"invalid COFF name"),
        "invalid-utf8-name": (replace(raw, 20, b"\xff"), b"invalid COFF name"),
        "relocation-outside-section": (replace(raw, reloc_at, u32(0xffffffff)), b"invalid COFF relocation"),
        "relocation-to-aux": (replace(raw, reloc_at + 4, u32(1)), b"invalid COFF relocation"),
        "relocation-to-absent-symbol": (replace(raw, reloc_at + 4, u32(0xffffffff)), b"invalid COFF relocation"),
        "bad-overflow-sentinel": (replace(overflow, over_at + 4, u32(1)), b"invalid COFF relocation"),
        "short-overflow-count": (replace(overflow, over_at, u32(65535)), b"invalid COFF relocation"),
        "paired-amd64-relocation": (replace(raw, reloc_at + 8, u16(15)), b"paired AMD64"),
        "legacy-line-records": (replace(raw, sec_at + 34, u16(1)), b"legacy line number records"),
        "unsupported-machine": (replace(raw, 0, u16(0x01c4)), b"expected an i386"),
        "optional-header": (replace(raw, 16, u16(1)), b"expected a standard Windows COFF object"),
        "executable-flag": (replace(raw, 18, u16(2)), b"expected a standard Windows COFF object"),
        "pe-signature": (b"MZ" + bytes(62), b"expected a standard Windows COFF object"),
        "archive-signature": (b"!<arch>\n", b"expected a standard Windows COFF object"),
        "thin-archive-signature": (b"!<thin>\n", b"expected a standard Windows COFF object"),
        "bigobj-or-import-signature": (b"\x00\x00\xff\xff" + bytes(52),
                                       b"expected a standard Windows COFF object"),
    }
    for label, (data, reason) in malformed.items():
        path = work / f"{label}.obj"
        path.write_bytes(data)
        require_rejection(binary, path, reason)
    result = subprocess.run([binary, "coff"], capture_output=True, timeout=15)
    assert result.returncode == 2 and not result.stdout and b"coff FILE" in result.stderr, result
    return len(malformed) + 1


def check(binary, clang, readobj, work):
    source = work / "fixture_with_a_long_name.c"
    source.write_text(SOURCE, encoding="utf-8")
    totals = Counter()
    amd64 = work / "x86_64.obj"
    models = {}
    for target, machine in TARGETS.items():
        path = work / f"{target}.obj"
        run(clang, f"--target={target}-pc-windows-msvc", "-ffunction-sections", "-fdata-sections",
            "-g", "-gcodeview", "-c", source.name, "-o", path, cwd=work)
        models[target] = compare(binary, readobj, path, machine)

    raw = amd64.read_bytes()
    model = models["x86_64"]
    assert any(s["raw_size"] and not s["raw_offset"] and s["name"] == ".bss"
               for s in model["sections"])
    assert any(s.get("section_definition", {}).get("selection") == 5 for s in model["symbols"])
    assert any(s["aux_count"] > 1 and s.get("file_name") == source.name for s in model["symbols"])
    assert any(s.get("weak_external") for s in model["symbols"])

    long_section = next(s for s in model["sections"] if s["name"] == ".fixture_very_long_section")
    at = 20 + (long_section["number"] - 1) * 40
    offset = int(raw[at + 1:at + 8].rstrip(b"\0"))
    base64_name = b"//" + bytes(COFF_ALPHABET[(offset >> shift) & 63] for shift in (30, 24, 18, 12, 6, 0))
    base64_object = work / "base64-section-name.obj"
    base64_object.write_bytes(replace(raw, at, base64_name))
    models["base64"] = compare(binary, readobj, base64_object, "amd64")

    assembly = work / "overflow.s"
    assembly.write_text(".data\n.rept 65536\n.long external_data\n.endr\n", encoding="ascii")
    overflow = work / "overflow.obj"
    run(clang, "--target=x86_64-pc-windows-msvc", "-c", assembly, "-o", overflow)
    overflow_model = compare(binary, readobj, overflow, "amd64")
    assert any(s["relocation_count_field"] == 65535 and s["relocation_count"] == 65536
               for s in overflow_model["sections"])
    models["overflow"] = overflow_model

    assembly.write_text(".text\n", encoding="ascii")
    empty = work / "no-symbol-table.obj"
    run(clang, "--target=x86_64-pc-windows-msvc", "-c", assembly, "-o", empty)
    assembled = empty.read_bytes()
    empty.write_bytes(replace(assembled[:struct.unpack_from("<I", assembled, 8)[0]], 8, bytes(8)))
    models["no-symbol-table"] = compare(binary, readobj, empty, "amd64")

    header_only = work / "no-sections.obj"
    header_only.write_bytes(replace(empty.read_bytes()[:20], 2, bytes(2)))
    models["no-sections"] = compare(binary, readobj, header_only, "amd64")

    refusals = check_rejections(binary, work, raw, model, overflow.read_bytes(), overflow_model)
    for parsed in models.values():
        totals.update(sections=len(parsed["sections"]), symbols=len(parsed["symbols"]),
                      relocations=sum(s["relocation_count"] for s in parsed["sections"]))
    print(f"COFF metadata matches LLVM across {len(models)} objects "
          f"({totals['sections']} sections, {totals['symbols']} primary symbols, "
          f"{totals['relocations']} relocations). {refusals} clean refusals.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--llvm-readobj")
    args = parser.parse_args()
    clang = shutil.which(args.clang)
    if not clang:
        parser.error("install Clang or pass --clang PATH")
    readobj = args.llvm_readobj or shutil.which("llvm-readobj")
    if not readobj:
        for prefix in (Path("/opt/homebrew"), Path("/usr/local")):
            candidate = prefix / "opt/llvm/bin/llvm-readobj"
            if candidate.is_file():
                readobj = str(candidate)
                break
    if not readobj:
        parser.error("install LLVM or pass --llvm-readobj PATH")
    with TemporaryDirectory(prefix="sang-coff-") as tmp:
        check(args.binary.resolve(), Path(clang).absolute(), readobj, Path(tmp))


if __name__ == "__main__":
    main()
