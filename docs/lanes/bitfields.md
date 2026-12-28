# C bitfield layouts

`exsanguinate parse-c` places C bitfields in structures and unions for the little-endian x86 System V profiles `lp64` and `ilp32`. For example, the project below stores `ready` and `mode` in byte 0, starting at bits 0 and 1 respectively. The unnamed zero-width declaration advances the next member to byte 4. The structure is eight bytes and aligned to four bytes on both profiles.

```c
struct Status {
    unsigned ready:1, mode:3;
    unsigned :0;
    unsigned char value;
};
```

```sh
build/exsanguinate parse-c status.h --abi lp64 > status.json
build/exsanguinate parse-c status.h --abi lp64 --html > status-types.html
build/exsanguinate workbench status.json > status-workbench.html
python3 -B harness/cparse_bits_check.py build/exsanguinate
```

The standalone type browser shows the byte offset, first bit, width, occupied bytes and a link to the base type. In the workbench, expand **Data types** and choose the containing structure or union. Each bitfield appears with its own offset and width, including when several fields share a byte. The source name is omitted for unnamed fields. Zero-width fields occupy zero bytes and appear at their alignment boundary.

In project JSON, a composite's `children` retain declaration order. A `bit_field` record has a byte `offset` and byte `size` as decimal strings, numeric `bit_offset` from the least-significant bit of that first byte, and numeric `bit_size`. A field's byte span is the minimum required to hold it at that bit offset. `datatype` and `datatype_namespace` identify its C storage base using the project's existing type reference conventions. The aggregate's full extent and alignment remain in `c_layouts`.

## Supported declarations

Integer types, `_Bool`, complete enums and typedefs of these types can serve as bitfield bases. Widths can be decimal, octal or hexadecimal integer literals or previously declared enum constants. The parser accepts adjacent fields with different base types, unnamed padding, zero-width barriers, shared declaration lists, anonymous composites and the existing `#pragma pack` directives. A named nonzero field contributes its capped natural alignment to the aggregate. An unnamed field can consume space or force a boundary. In a union, every field begins at bit zero.

An oversized or negative width, named zero-width field, noninteger base, incomplete aggregate, or composite with zero byte extent fails without output. Width expressions, suffixes, preprocessing macros, and compiler-specific layout attributes remain outside this parser's grammar. The tested layout profiles are x86. Merging a header that declares bitfields into an AArch64 project is refused because ARM target conventions can change the alignment of unnamed fields.

Ghidra PROGRAM XML cannot represent these bit positions. `export-xml` refuses a project containing bitfields and produces no XML. Keep the JSON for workbench use or browse the header directly with `--html`.

## Source and verification

The parser follows Ghidra 12.0.3 `CParser.StructDeclarator` and `CompositeHandler.add` for named and unnamed declarations. `BitFieldDataType` defines the underlying type, bit position and minimum storage span. `AlignedComponentPacker` provides the allocation-window and zero-width-boundary reference. The Blood implementation applies Clang's x86 rules for aggregate alignment and explicit pack caps and rejects excessive declared widths. Ghidra's `DataTypesXmlMgr.writerMember` leaves bitfield encoding unspecified, and its XML `DtParser` uses a datatype mode without bitfield modifiers. Ghidra sources are Apache-2.0 licensed. [Ghidra 12.0.3 sources](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build)

The harness compares Clang's C11 record dumps with the native output for each profile. Its fixtures cover 284 aggregates and 936 bitfields per ABI, including all six pack settings, mixed widths, cross-byte storage, named and unnamed union fields, zero-width barriers, enum and typedef bases, and nested anonymous members. It checks the type browser and workbench payloads, merges in both directions, refusal of lossy XML output, normal XML export for an ordinary header, and 17 malformed or unsupported declarations plus an ILP32 width limit.
