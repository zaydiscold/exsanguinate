# PROGRAM XML function storage

Exsanguinate preserves the legacy `STACK_VAR OFFSET` spelling accepted by Ghidra 12.0.3. It appears as `offset` inside a function's `stack_frame.children` array. Current records keep `stack_ptr_offset`. Each row needs exactly one of these fields, and a legacy row also needs an explicit `size`. Both fields store signed numeric spellings as strings. Export uses the same attribute spelling and writes the current JSON values for the local or parameter name, datatype, namespace, size and comments.

Ghidra's PROGRAM XML importer selects a textual `TYPEINFO_CMT` signature when present. For the explicit-storage case, the fixture uses Ghidra's default signature source so the exported function has no `TYPEINFO_CMT`. It exercises a separate function with a textual signature. Ghidra's normal exporter always uses `STACK_PTR_OFFSET`; the legacy control changes the spelling of one record from that real export and keeps its size.

## Reproduce

With Ghidra 12.0.3's `analyzeHeadless` on PATH, run from the repository root.

```sh
python3 -I harness/build.py --lint
python3 -B harness/import_xml_check.py build/exsanguinate
python3 -B harness/export_xml_check.py build/exsanguinate
python3 -B harness/xml_records_check.py build/exsanguinate
```

The new check generates a 64-byte x86 fixture, exports it from Ghidra, and tests control and returned XML in fresh headless projects with auto-analysis disabled. It compares the normalized PROGRAM records and checks that the second native import reproduces the first JSON project. Java checks the typedef return, register and stack arguments and their comments, the struct-typed stack local, a separate textual signature, and the 128-bit XMM0 value over its four-byte address range. The modern export contains 31 register range rows, including Ghidra's aliases for XMM0.

The legacy test imports an otherwise identical PROGRAM document into Ghidra and Exsanguinate. It edits the local name and comment in JSON, then verifies both edits, the original stack offset and the original datatype in fresh Ghidra. The native checks also reject missing, conflicting or empty offset fields and a legacy offset without a size.

| Input | Baseline `1ba4486` | Ghidra 12.0.3 |
| --- | --- | --- |
| Modern Ghidra export | Imports | Restores the typed functions and register context |
| Same local with legacy `OFFSET="-0x8" SIZE="0x4"` | Rejects with `DocError.InvalidRecord` | Restores the same local |
| Legacy `OFFSET` without `SIZE` | Rejects with `DocError.InvalidRecord` | Reports a null size while reading the stack variables |
