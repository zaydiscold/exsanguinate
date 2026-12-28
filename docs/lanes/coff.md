# Windows COFF object metadata

Run `exsanguinate coff FILE.obj` to print one JSON document for a standard little-endian Windows COFF object targeting i386, AMD64, or ARM64. The command reads a regular file in native Blood. It returns status 2 and a diagnostic on stderr for unsupported or malformed input, with no partial JSON report.

- `header` gives the machine, timestamp, file characteristics, section count, symbol table offset and record count, and string table offset and size. The symbol record count includes auxiliary records.
- `sections` preserves section table order. Each row reports its one-based section number, name, virtual and raw ranges, file offsets, characteristics, and relocation records. Names can be inline or use decimal or base-64 string-table offsets. An uninitialized section can have a nonzero size and a zero raw data pointer.
- `relocations` preserves record order within each section. Each row gives the stored virtual address, raw symbol-table index, and machine-specific numeric type. `relocation_count_field` is the 16-bit header field. `relocation_count` is the number of actual entries after removing the count record used for relocation overflow.
- `symbols` lists primary symbols in file order with their original zero-based record indices, values, signed section markers, raw type and storage class. Auxiliary rows appear as 18-byte hexadecimal strings attached to their primary symbol. The parser also decodes file names, regular static section definitions (including COMDAT selection and associated section number), and weak externals with a single auxiliary record.

The parser checks table and payload bounds and rejects overlapping nonempty data regions, invalid names and symbol indices, and non-absolute relocations with invalid destinations. Input files and JSON output are each limited to 32 MiB. Referenced string-table names must be UTF-8 and at most 4,096 bytes. The command explicitly refuses PE images, COFF archives, bigobj and short import objects, unsupported machines, legacy line-number records, and AMD64 PAIR relocations. Relocations are reported as metadata. Applying them, interpreting section contents, creating a program model, and decoding other auxiliary record layouts are outside this lane.

The read path follows Ghidra 12.0.3's `CoffFileHeader`, `CoffSectionHeader`, `CoffSymbol`, and `CoffRelocation` in `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/coff`. The regression oracle is LLVM's `llvm-readobj`; the harness also compares opaque auxiliary records against the fixture bytes.

From the repository root, with Clang and LLVM installed, run:

```sh
python3 -I harness/coff_check.py build/exsanguinate
```

The [harness](../../harness/coff_check.py) compiles its own C and assembly fixtures for the three Windows targets. It compares every reported section, primary symbol and relocation, including a 65,536-relocation section, and exercises the alternate long-name encoding and empty tables using variants of those fixtures. It checks refusal behavior using mutated copies. Use `--clang PATH` or `--llvm-readobj PATH` to select a tool installation. Verified locally with Apple Clang 21.0.0 and LLVM 23.1.8.
