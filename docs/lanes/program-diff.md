# Program Diff

`exsanguinate diff BASE.json TARGET.json [BASE.bytes TARGET.bytes]` compares
Exsanguinate v1 projects by absolute address in a flat address space. It reads the
inputs and prints one JSON report to stdout. The optional byte files must both
be supplied as explicit paths.

| Report type | Addresses reported |
| --- | --- |
| `memory_added`, `memory_removed` | Memory present on only one side, including the tail of a resized block |
| `memory_attributes` | Shared memory where the name, permissions, block comment, volatility, or artificial flag differs |
| `bytes` | Shared addresses with a different value in the two supplied byte mappings |
| `initialized`, `uninitialized` | Shared addresses known to change initialization state |
| `comments`, `bookmarks` | Addresses with comments or bookmarks added, removed, or edited |
| `symbols` | Addresses with changes in saved labels, symbols, or named function entries when a symbol table is absent |
| `annotations` | Addresses with changes in saved per-function annotation records, using the entry address when the record has no address |

Ranges are sorted, coalesced and half-open. Each endpoint is a hexadecimal
string. A single changed address at `0x1000` is represented as
`{"start":"0x1000","end":"0x1001"}`. Addresses count once per type. Types can
overlap, so the top-level `ranges_total` adds the per-type range counts.
`addresses_total` and `ranges_total` in each change group are exact even when only
its first 512 ranges are shown. `ranges_omitted` counts the ranges omitted
across all groups. `compared_bytes` is the size of the intersection of the two
explicit byte mappings. It is zero for a metadata-only comparison.

Native analyzer projects map file contents through each region's
`file_offset`. Supply the original backing files in that case. XML import
projects map each region's `contents` through `relative`, `file_offset` and
`length`. For supplied XML byte mappings, the command verifies the project's
`sidecar_sha256`. Only the bytes covered by matching virtual addresses contribute to the
byte comparison. Packed Ghidra imports include explicit initialization state in
`memory`; their `regions` projection is validated against it. Initialization changes
require evidence on both sides.

The comparison rejects incompatible processors or declared address widths
or endianness, ambiguous records, overlapping virtual ranges, non-flat
or aliased address mappings, overflowing ranges, and invalid sidecar
mappings or digests. Inputs are bounded to 16 MiB per project and 64 MiB
per byte file and mapped image. Arrays and collected records and spans
are limited to 131,072 entries. The exclusive end must fit in 64 bits.

The behavior reference is Ghidra 12.0.3
`Ghidra/Features/Base/src/main/java/ghidra/program/util/ProgramDiff.java`
and `ProgramMemoryComparator.java` (Apache-2.0). For the covered fixture,
Ghidra's `BYTE_DIFFS` equals the union of the changed byte values, memory
extent differences and initialization changes. This command reports them
separately. The test also compares Ghidra's comment, symbol, and bookmark
address sets. Function body matching belongs to `compare`. Code units,
references, equates, register context and source maps are outside this
command's scope.

Run the standalone harness against a built executable. Its optional oracle
uses the installed Ghidra and independent in-memory programs.

```sh
python3 -I harness/program_diff_check.py build/exsanguinate
python3 -I harness/program_diff_check.py build/exsanguinate --ghidra /Applications/ghidra_12.0.3
```
