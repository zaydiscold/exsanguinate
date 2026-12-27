# Compare Ghidra type archive layouts

```sh
exsanguinate type-diff NAME ARCHIVE.gdt ARCHIVE.gdt [ARCHIVE.gdt ...]
exsanguinate type-diff /winnt.h/_LIST_ENTRY windows_vs12_32.gdt windows_vs12_64.gdt
exsanguinate type-diff sockaddr_in windows_vs12_32.gdt windows_vs12_64.gdt
```

Pass a case-sensitive type name or its absolute Ghidra category path. Quote names with spaces or escaped category separators. Use explicit archive paths for custom installations. A bare filename first resolves relative to the current directory, then under the standard macOS Ghidra 12.0.3 installation in `Features/Base/data/typeinfo/*/` and `Features/Base/data/pcodetest/`. Ambiguous installed filenames require explicit paths. Repeated inputs are rejected by path or filesystem file identity when the filesystem exposes it.

## Reading the report

The command writes one JSON object. `archives` preserves argument order. Each archive reports `exact`, `missing` or `ambiguous` and lists the matching category paths and kinds. An exact struct, union, or typedef resolving to either includes a `layout` with its stored size, alignment, component count, and defined members. Ghidra can store a union's component count as zero even when the union has defined members. Missing alignment appears as null.

`comparisons` uses zero-based indices into `archives` and includes all input-order pairs with a single match on each side. Different category paths or type kinds get their own statuses. A typedef that changes its known underlying identity receives `different-target`. No member pairing is made in those cases. An exact enum, builtin, function definition, or typedef without a composite layout still appears in the search. Its pair reports `unsupported-layout` when there is no supported composite layout to compare.

Paired layouts report whether size, known alignment and stored component count changed. Their member indices refer to each archive's `layout.members` array. A unique explicit field name pairs with the matching name in the other archive. Unnamed fields pair by ordinal. Duplicate explicit names stay unpaired, so the report shows additions and removals for them. Differences include ordinal, byte offset, byte length, bit position or declared width, and referenced type identity. Field renames appear as removal and addition.

The report uses the existing type labels for display. The identity uses a structured token sequence with the referenced type's kind, category and name, plus builtin class, typedef targets, and pointer and array shape where available. Dynamic pointer width follows archive ABI and the stored field length shows its byte extent. Pairing and identity checks use the named paths and type information independently of byte size and archive-local record IDs. `same-layout` means the compared stored fields agree. When the comparison lacks alignment or a paired field's identity, it reports `indeterminate` unless a known difference already establishes `different`.

A valid search exits 0, including searches with differences, ambiguity or no matches. Usage, file and format errors exit 2 before any report is written.

## Verification

```sh
python3 -I harness/build.py --lint
python3 -B harness/type_diff_check.py build/exsanguinate
```

The check searched all 16 archives in Ghidra 12.0.3. The installed Windows archives both returned `/winnt.h/_LIST_ENTRY`. The 32-bit definition was 8 bytes with alignment 4 and pointer offsets 0 and 4. Its 64-bit counterpart was 16 bytes with alignment 8 and offsets 0 and 8. `sockaddr_in` returned two category paths in each Windows archive. The harness also validated the Rust `String` and generic C `pthread_attr_t` union, missing results, and malformed, missing, repeated and aliased input files.

The second check takes the shared Ghidra slot and creates temporary x86 GCC ILP32 and LP64 datatype archives through the public `FileDataTypeManager` API. Ghidra reopens the saved archives for independent readback. Native results agreed on both `Packet` layouts and their ten defined members, including offsets, extents, ordinals and bitfield metadata. The definitions were 16 and 24 bytes with alignments 4 and 8. The fixtures also exercise typedef-to-struct lookup, different struct and union kinds, an ambiguous bare name, equal-width `Token` fields with different category paths, and equal-width outer pointers with different nested pointer widths. The fixture runs with a private Java home and checks the size and modification time of each archive before and after the native reads.

## Limits and attribution

- Select 2 to 16 packed `.gdt` files. The existing packed reader caps the file and the inflated payload at 128 MiB each and verifies the packed payload framing and checksum.
- Input arguments, matching category paths and member names can be up to 4,096 bytes. Each archive can return up to 256 candidates and 4,096 defined members of an exact composite. Wrapper resolution is bounded to 32 steps and identity strings to 8,192 bytes. The JSON report is capped at 16 MiB.
- Layout coverage is limited to the selected composite's stored offsets and extents and to nominal identities for referenced types. Enum values, function signatures, comments, settings, nested layouts and generated pointer or array names are outside that coverage. The command reads only the supplied archives. Treat its results as comparisons of stored layouts and use archives that remain stable during the read.
- The native command reuses Exsanguinate's packed reader, database reader, categories, composite and component readers, and display-name resolver. Named reference schemas and bitfield IDs follow the Ghidra 12.0.3 data adapters and `BitFieldDBDataType`. Ghidra source attribution and the Apache 2.0 license are recorded in [NOTICE.md](../../NOTICE.md) and [LICENSE-GHIDRA.txt](../../LICENSE-GHIDRA.txt). Ghidra and its supplied archives are external inputs. Java is needed only for the independent test fixture.
