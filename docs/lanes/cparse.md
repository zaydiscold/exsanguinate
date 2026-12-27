# Import C declarations

`exsanguinate parse-c` reads a C header in Blood. The default output is a Bloodwork v1 project containing Ghidra-compatible `data_types` records plus `c_layouts` with byte sizes and alignments. Use `--html` to browse the same definitions and follow field types in the standalone type browser. Use `--project` to add the types to an existing compatible project. The input files remain unchanged. Output goes to standard output.

```sh
B=build/exsanguinate
H=harness/cparse_fixture.h
"$B" parse-c "$H" > build/layouts.json
"$B" parse-c "$H" --abi ilp32 --html > build/layouts32.html
"$B" export-xml build/layouts.json > build/layouts.xml
"$B" parse-c "$H" --project build/snapshot.json > build/typed.json
"$B" workbench build/typed.json > build/typed.html
```

The standalone project contains declarations and no program bytes. The workbench preserves those declarations. The type browser displays the detailed layouts. The merge example uses the AArch64 Mach-O sample from `harness/showcase.py`. Merge refuses a duplicate type name or incompatible target.

## Supported declarations

The parser adapts Ghidra 12.0.3 CParser's composite and enum specifiers, declaration lists and typedef handling. It accepts named structs, unions, enums, anonymous types with a direct typedef, forward tags completed in the same header, pointers, fixed-size arrays, ordinary scalar fields and typedef chains. Enum values accept signed C integer literals and earlier enum names within signed 32-bit range. The parser recognizes the exact include lines for `<stdint.h>` and `<stddef.h>` and supplies common fixed-width and pointer-size names internally. It opens no included files and invokes no external program.

The default LP64 layout uses x86-64 System V sizes and natural alignment. ILP32 uses i386 System V alignment with four-byte pointers and four-byte alignment for double and long long. Both use four-byte enums. The tested declarations also match Apple arm64 LP64. Pointers and arrays keep their byte extents. Qualifiers do not affect layout and are omitted.

Unsupported syntax, missing definitions, bitfields, flexible arrays, function declarators, packing directives and oversized layouts fail without producing a partial project. The input limit is 2 MiB and 131,072 tokens. The project and browser payload limit is 16 MiB. The main remaining gaps are preprocessing, bitfield and packing rules, and function prototypes.

## Verification

```sh
python3 -B harness/cparse_check.py build/exsanguinate --headless --bulk
```

On 2026-12-27 with Blood dev 0.0.25 at `ca3b4dc0d57c`, Clang checked eight type sizes and alignments, 23 named member offsets and lengths, and four enum values on x86-64, i386 and Apple arm64. The test also checked workbench loading, the browser payload and XML round trips. A separate LP64 pass generated 1,000 structures with 3,000 fields and checked each against Clang. Invalid declarations and ABI or name conflicts returned no output.

For the two x86 targets, the harness added a four-byte test memory section to the exported PROGRAM XML and imported it into a fresh Ghidra 12.0.3 project. The Java readback agreed on all eight sizes, 23 named fields and four enum values for each ABI. It does not check Ghidra alignment settings. Directly emitting the original spellings initially produced the following mismatches on x86-64.

| Item | Clang size | First Ghidra import | Final Ghidra import |
| --- | ---: | ---: | ---: |
| Payload union | 16 | 13 | 16 |
| Node.body | 16 | 13 | 16 |
| Node.counter | 8 | 4 | 8 |

Ghidra's XML loader derives a union's size from its largest member. When tail padding is required, the exporter adds an unnamed storage member marked with an ABI padding comment. The type browser still lists only the source fields. The loader also read `long` as four bytes with the x86-64 GCC language provider. The project uses `longlong` or `ulonglong` as the XML storage spelling for eight-byte longs. This preserves layout while losing the original C spelling.

### Distinguishing typedefs from builtins

The C name `uint` can be a typedef for `char` even though Ghidra calls its unsigned integer builtin `uint`. Previously the parser reused an array from a different type with the same display name. The following structure incorrectly occupied 16 bytes, or four bytes with the fields reversed.

```c
typedef char uint;
struct S { unsigned int a[2]; uint b[2]; };
```

The parser now keys pointers by base type ID and arrays by base ID and all dimensions. The browser shows C primitive spellings. Ghidra XML places declarations that share a builtin's name in the `/C` category and keeps builtin references at `/`. Merging into an older project that would intercept a builtin at the root fails without output.

The headless check above independently parses each field order on both x86 targets. Clang and Ghidra agree on a 12-byte structure in all four cases. Ghidra also reports the expected base paths for ten fields per case, including double pointers, equal-width typedefs and multidimensional arrays.
