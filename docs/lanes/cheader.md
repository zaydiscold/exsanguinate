# Export C layouts from a Ghidra type archive

`exsanguinate export-c` writes a C11 header to standard output. Supply a composite name, a category path, or omit the selector to export the archive. A name selects all matching records. A full path narrows the selection. Missing matches exit with status 1. Invalid inputs exit with status 2. Both leave standard output empty.

```sh
G=/Applications/ghidra_12.0.3/Ghidra
T="$G/Features/Base/data/typeinfo"
build/exsanguinate export-c "$T/rust/rust-common.gdt" /rust-common-types.h/String > build/string-layout.h
build/exsanguinate export-c "$T/generic/generic_clib_64.gdt" > build/generic-layout.h
clang -std=c11 -Wall -Wextra -Werror -fsyntax-only -x c build/generic-layout.h
python3 -B harness/cheader_check.py build/exsanguinate --ghidra "$G" --all
```

The Blood implementation follows Ghidra's `DataTypeWriter` ordering. It declares pointer targets first and emits embedded composites before their users. It resolves typedef chains, preserves array dimensions, emits padding for stored gaps, and checks sizes, alignments and member offsets with C11 assertions. Clang and GCC extensions provide packing, alignment and member offsets. Pointer fields fall back to byte storage when the target compiler has a different pointer width. Include the resulting header in isolation to avoid collisions with system declarations.

## Checks against Ghidra 12.0.3

On 2026-12-27, Blood dev 0.0.25 at `ca3b4dc0d57c` produced headers for all 16 installed GDT archives. Clang compiled all 16. The Java reference uses Ghidra's `ItemDeserializer` and `DBHandle` to read the stored tables independently. The harness compares the assertions Clang evaluated against those records. A separate synthetic fixture checks embedded dependencies and pointers with 32-bit and 64-bit Clang targets.

| Stored record | Observed result |
| --- | ---: |
| Complete struct and union definitions with matching sizes | 15,767 |
| Zero-size types represented by declarations only | 1,039 |
| Ordinary fields with matching byte offsets and sizes | 83,155 |
| Ordinary fields with generated identifiers | 157 |
| Ordinary fields with opaque byte storage | 27,645 |
| Bit records handled as storage or alignment markers | 889 |
| Zero-length ordinary fields omitted from storage | 49 |

Opaque fields and renamed fields are subsets of the ordinary fields. The byte-layout checks do not validate semantic type identity, calling conventions or the target compiler's bit allocation. The macOS archive stores two pairs of ordinary fields at coincident offsets in `struct tss`. The exporter uses anonymous unions to preserve those offsets.

## Limits

Stored bit positions appear in comments. Shared bit storage uses byte arrays. Unexpected partial overlap, out-of-bounds lengths and circular by-value definitions stop the export. The input limit is 128 MiB and output is capped at 64 MiB. The largest remaining gaps are callable function-pointer declarations, enum and typedef definitions, and target-specific bitfield declarations. Unsupported field types preserve their extents with labeled byte storage.

## Local export cost

A single release run on Apple silicon using `/usr/bin/time -l build/exsanguinate export-c "$T/win32/windows_vs12_64.gdt" > build/windows-layout.h` wrote 12,378,539 bytes in 0.05 seconds with 91,979,776 bytes maximum resident memory. The corresponding generic C library export wrote 1,462,981 bytes in 0.01 seconds with 21,184,512 bytes maximum resident memory. The Java reference reads the original records and does not emit equivalent headers, so these measurements establish no speed ratio against Ghidra.
