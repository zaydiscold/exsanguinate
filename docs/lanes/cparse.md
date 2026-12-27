# Import C declarations

`exsanguinate parse-c` reads a C header in Blood. The default output is an Exsanguinate v1 project containing Ghidra-compatible `data_types` records, `c_layouts` with byte sizes and alignments, and `c_prototypes` when the header declares functions. Use `--html` to browse the same definitions and follow field types in the standalone type browser. Use `--project` to add the types to an existing compatible project. The input files remain unchanged. Output goes to standard output.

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

The parser adapts Ghidra 12.0.3 CParser's composite and enum specifiers, declaration lists and typedef handling. It accepts named structs, unions, enums, anonymous types with a direct typedef, inline anonymous structs and unions, forward tags completed in the same header, pointers, fixed-size arrays, ordinary scalar fields and typedef chains. Enum values accept signed C integer literals and earlier enum names within signed 32-bit range. The parser recognizes the exact include lines for `<stdint.h>` and `<stddef.h>` and supplies common fixed-width and pointer-size names internally. It opens no included files and invokes no external program.

The default LP64 layout uses x86-64 System V sizes and natural alignment. ILP32 uses i386 System V alignment with four-byte pointers and four-byte alignment for double and long long. Both use four-byte enums. The tested declarations also match Apple arm64 LP64. Pointers and arrays keep their byte extents. Storage types omit qualifiers. Prototype declarations preserve them.

Unsupported syntax, missing definitions, bitfields, flexible arrays, function-pointer declarators and oversized layouts fail without producing a partial project. The input limit is 2 MiB and 131,072 tokens. The project and browser payload limit is 16 MiB. The main remaining gaps are preprocessing, bitfields, custom alignment attributes and nested declarators.

## Nested anonymous structs and unions

```c
typedef struct {
    char tag;
    union {
        struct { short code; short flags; };
        unsigned int raw;
    };
    struct { short value; } rows[2];
} Record;
```

Both x86 profiles place `Record.code`, `Record.flags` and `Record.raw` at bytes 4, 6 and 4. `rows` starts at byte 8 and contains two two-byte elements. The structure has size 12 and alignment 4. A member without a declarator promotes the child names into the enclosing C scope. Duplicate promoted names, including collisions with named members, fail without a partial project. A named member such as `rows` keeps its own scope.

Each inline definition receives a stable storage name from its enclosing type and its order among that type's inline definitions. For example, `Record.anon1` and `Record.anon1.anon1` appear under `/C/Anonymous`. An unnamed member is stored at its byte offset without a `name` attribute. Follow the member's type link in the browser to see its nested fields. Ghidra PROGRAM XML preserves these components as nested storage and can reorder union members whose type references resolve on a later pass. The compiler's C member lookup rules apply to the original header. Top-level anonymous definitions require a direct first typedef declarator. Local tagged definitions and nesting past 32 levels are refused.

```sh
python3 -B harness/cparse_layout_check.py build/exsanguinate --headless
```

The fixture compiles with Clang on x86-64 and i386. It checks 13 record layouts on each ABI, including nested unions, packing, arrays, shared declarations, recursive pointers and promoted member offsets. It also verifies browser links, workbench data, XML round trips and project merges. With `--headless`, Ghidra 12.0.3 reads back the composite sizes, direct member offsets and lengths, and references to generated types.

The implementation follows the unnamed member handling in Ghidra 12.0.3 `CParser.StructDeclaration` and the PROGRAM member representation in `DataTypesXmlMgr`, both inspected in the distribution's `Base-src.zip`. Clang serves as the C11 layout reference. Bitfield declarations still fail at the lexer. Ghidra's `DataTypesXmlMgr.writerMember` leaves bitfield encoding unspecified, and its `DtParser` uses a datatype mode that rejects bitfield modifiers. PROGRAM XML cannot faithfully carry adjacent bit positions through this path. [Ghidra 12.0.3 source](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build).

## Packing declarations

```sh
B=build/exsanguinate
H=harness/cparse_packing.h
"$B" parse-c "$H" > build/packed.json
"$B" parse-c "$H" --abi ilp32 --html > build/packed32.html
"$B" export-xml build/packed.json > build/packed.xml
```

Place each directive on its own line between declarations. This example saves the current alignment limit, caps the next record's members at two bytes, then restores the old limit.

```c
#pragma pack(push, wire, 2)
typedef struct { char tag; double value; char end; } Reading;
#pragma pack(pop, wire)
```

On both supported x86 targets, `Reading.value` starts at byte 2, `end` starts at byte 10, and the structure occupies 12 bytes. A nested record keeps the layout it had at its own definition. The outer cap limits where that member starts. An array of two readings still occupies 24 bytes.

| Directive | Effect |
| --- | --- |
| `#pragma pack(n)` | Limit each member's natural alignment to at most 1, 2, 4, 8 or 16 bytes. |
| `#pragma pack()` or `#pragma pack(0)` | Restore natural alignment and keep the saved stack intact. |
| `#pragma pack(push)` or `#pragma pack(push, n)` | Save the current limit, then optionally set a new one. |
| `#pragma pack(push, id)` or `#pragma pack(push, id, n)` | Name the saved limit. |
| `#pragma pack(pop)` or `#pragma pack(pop, id)` | Restore the most recent save or unwind through the most recent matching name. |

The importer follows Clang's x86 behavior for unnamed saves and restores. Zero in a push resets the active limit. It refuses missing or unmatched saves, unsupported widths, numeric overrides on pop, macro expressions and directives inside declarations. Compiler-specific packing attributes, bitfields and custom alignment flags are outside this profile. The project records a nonzero cap in `c_layouts[].pack` alongside the actual alignment. The browser shows the cap on the type. A limit of 16 can leave a type naturally aligned to only four or eight bytes.

A project merge rejects conflicting ABI, byte order, file width and language metadata. For example, an ELF32 project paired with an x86-64 GCC language cannot safely use LP64 layouts. The importer also rejects Windows and Portable Executable targets because the two profiles assume System V rules.

## Function prototypes

```sh
B=build/exsanguinate
H=harness/cparse_prototypes.h
"$B" parse-c "$H" > build/signatures.json
"$B" parse-c "$H" --html > build/signatures.html
"$B" export-xml build/signatures.json > build/signatures.xml
```

Ordinary C prototypes may use `extern` or `static`, return a value, pointer or `void`, and take named or unnamed parameters. Use `(void)` for an empty parameter list. A one-dimensional array parameter becomes a pointer to its element under C parameter adjustment. The importer rejects C11 declarations with unspecified arguments such as `int legacy();`, callbacks, function bodies, duplicate declarations, tags local to a prototype and multidimensional parameter arrays that need pointer-to-array syntax. Limits are 256 parameters per function and 65,535 bytes of normalized declaration text before the terminator.

Each `c_prototypes` record retains the normalized declaration, name, variadic flag, return storage type and width, and ordered parameters with zero-based ordinals, storage types, widths and optional names. The browser links return and parameter types under `/functions`. Importing a prototype creates no code address or executable function.

Fixed signatures also become `function_def` records for Ghidra PROGRAM XML. For example, `const char *lookup(Code code, const Point *at);` has a pointer return and two parameters. The declaration preserves both `const` qualifiers, while the XML stores the return as `char *`. XML round trips preserve the type records only. Ghidra 12.0.3 PROGRAM XML has no variadic flag. The parser warns when writing a project with variadic declarations and retains them in `c_prototypes` and the browser. It omits them from `data_types` to avoid reporting a fixed argument count.

## Verification

```sh
python3 -B harness/cparse_check.py build/exsanguinate --headless --bulk
```

On 2026-12-27 with Blood dev 0.0.25 at `ca3b4dc0d57c`, Clang checked eight type sizes and alignments, 23 named member offsets and lengths, and four enum values on x86-64, i386 and Apple arm64. The test also checked workbench loading, the browser payload and XML round trips. A separate LP64 pass generated 1,000 structures with 3,000 fields and checked each against Clang. Invalid declarations and ABI or name conflicts returned no output.

For the two x86 targets, the harness added a four-byte test memory section to the exported PROGRAM XML and imported it into a fresh Ghidra 12.0.3 project. The Java readback agreed on all eight sizes, 23 named fields and four enum values for each ABI. The packing comparison below separately checks Ghidra alignment settings. Directly emitting the original spellings initially produced the following mismatches on x86-64.

| Item | Clang size | First Ghidra import | Final Ghidra import |
| --- | ---: | ---: | ---: |
| Payload union | 16 | 13 | 16 |
| Node.body | 16 | 13 | 16 |
| Node.counter | 8 | 4 | 8 |

Ghidra's XML loader derives a union's size from its largest member. When tail padding is required, the exporter adds an unnamed storage member marked with an ABI padding comment. The type browser still lists only the source fields. The loader also read `long` as four bytes with the x86-64 GCC language provider. The project uses `longlong` or `ulonglong` as the XML storage spelling for eight-byte longs. This preserves layout while losing the original C spelling.

### Packing comparison

The same command checks `harness/cparse_packing.h`, then generates all 36 combinations of the six alignment limits on a record array and its enclosing structure. The generated declarations include named pops that unwind intervening saves and use CRLF line endings. On 2026-12-27 with the `2be9cb62` Blood toolchain pin, Clang verified 64 aggregate sizes and alignments and 242 member offsets and lengths per x86 ABI. Apple arm64 Clang also checked the 16 hand-written aggregates and 50 fields. Examples from the fixture follow.

| Type | x86-64 bytes | i386 bytes | What it checks |
| --- | ---: | ---: | --- |
| `Plain` | 24 | 16 | Natural double alignment |
| `ContainsPlain` | 28 | 20 | A natural inner record at offset two |
| `OddTwo` | 10 | 10 | Nine-byte union member rounded to a two-byte boundary |
| `One` | 13 | 9 | Four-byte integer and native pointer after a one-byte tag |
| `Combined` | 72 | 52 | Array stride and pointer placement after a reset |

Ghidra 12.0.3 imported all 64 sizes and 242 offsets and lengths correctly on each target. **PROGRAM XML preserves the byte layout but loses the packing setting.** The readback script reported `CP_ALIGNMENT Two 1 false`. All 64 imported types had packing disabled and alignment one. Only the 11 types already aligned to one byte matched their C alignment. Reuse the original header or JSON project when the type's alignment matters for subsequent composition. Reimporting the XML alone cannot recover that information.

### Prototype comparison

On 2026-12-27 the check above used Blood 0.0.25 with the `c537862f` toolchain pin. On x86-64 and i386, Clang's C11 syntax tree matched ten declarations and 18 parameters per ABI. Clang accepted redeclarations from the stored text and static size checks. The harness checked both merge orders with a type-only project, browser links, workbench preservation, XML reimport and rejection without partial output.

Ghidra 12.0.3 read all nine fixed signatures from PROGRAM XML per ABI. The harness checked the tenth, `void trace_values(const char *format, ...);`, directly through Ghidra's CParser. It compared argument order, names, storage widths, pointer depth, base types and variadic flags. Ghidra supplies names such as `param_2` for unnamed parameters. On i386, `size_t` resolves to `unsigned int` and the `resize` parameter reads back as a four-byte `uint`. On x86-64 it resolves to `unsigned long` and reads back as an eight-byte `ulonglong`.

### Distinguishing typedefs from builtins

The C name `uint` can be a typedef for `char` even though Ghidra calls its unsigned integer builtin `uint`. Previously the parser reused an array from a different type with the same display name. The following structure incorrectly occupied 16 bytes, or four bytes with the fields reversed.

```c
typedef char uint;
struct S { unsigned int a[2]; uint b[2]; };
```

The parser now keys pointers by base type ID and arrays by base ID and all dimensions. The browser shows C primitive spellings. Ghidra XML places declarations that share a builtin's name in the `/C` category and keeps builtin references at `/`. Merging into an older project that would intercept a builtin at the root fails without output.

The headless check above independently parses each field order on both x86 targets. Clang and Ghidra agree on a 12-byte structure in all four cases. Ghidra also reports the expected base paths for ten fields per case, including double pointers, equal-width typedefs and multidimensional arrays.
