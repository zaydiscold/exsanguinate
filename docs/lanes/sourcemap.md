# Exsanguinate source map

Run `build/exsanguinate sourcemap IMAGE ADDRESS [ADDRESS ...]` with decimal or
0x-prefixed link-time virtual addresses. Subtract any runtime slide first. For a
Mac build, pass the matching dSYM's inner DWARF file. The command reads the
line tables once and returns a JSON array in argument order, including repeats.

```sh
python3 -I harness/build.py --lint
python3 -I harness/sourcemap_check.py build/exsanguinate
```

A DWARF v5 smoke check uses a temporary directory under the local build tree.

```sh
(
  set -eu
  work=$(mktemp -d build/debug-lines.XXXXXX)
  trap 'rm -rf "$work"' EXIT
  printf 'int main(void) { return 7; }\n' > "$work/demo.c"
  clang -target x86_64-linux-gnu -gdwarf-5 -c "$work/demo.c" -o "$work/demo.o"
  ld.lld -e main "$work/demo.o" -o "$work/demo"
  pc=$(/opt/homebrew/opt/llvm/bin/llvm-dwarfdump --debug-line "$work/demo" | awk '/^0x/ {print $1; exit}')
  build/exsanguinate sourcemap "$work/demo" "$pc" 0
)
```

A mapped result has the form
`{"address":"0x201160","source":{"file":"/tmp/debug-lines/demo.c","line":1,"column":0}}`.
Unmapped PCs, non-executable addresses, unknown lines and ignored paths return
`"source":null`. Exit 1 indicates an unsupported image or unreadable line table.
Usage, address syntax and I/O errors return 2.

## Reference and scope

The command's executable-memory and source-file filtering draws on Ghidra 12.0.3
`Base/ghidra/app/util/bin/format/dwarf/DWARFImporter.java` (Apache-2.0).
Exsanguinate tests the requested PC against executable segments. Ghidra tests
row starts against its program memory map and stores the resulting source entries.

Blood's binfmt reader (MIT) supplies the v2–4 decoder, line row type and bounded
byte readers. The v5 decoder follows §6.2 of the
[DWARF v5 specification](https://dwarfstd.org/doc/DWARF5.pdf). File and
directory tables use zero-based indexes. The v5 state machine initializes the
file register to 1 at the start of each sequence and honors explicit switches
to file 0. Directory entry 0 supplies the compilation directory for relative
paths. Both decoders use half-open ranges, with the last live row at a
repeated address covering the bytes up to the next row or sequence end.

V5 path fields accept inline `DW_FORM_string` and 32-bit offsets via
`DW_FORM_line_strp` and `DW_FORM_strp`. ELF uses `.debug_line_str` and
`.debug_str`, and Mach-O uses their `__DWARF` counterparts
`__debug_line_str` and `__debug_str`. The parser consumes directory
indexes, numeric timestamp and size fields, and 16-byte MD5 fields from
the header. Source lookups use file names and directory indexes.

## Comparison on 2026-12-27

Validation staged the source and harness from `0003f5e` plus the source map
edits in a temporary directory. Blood dev `2be9cb62` reported 0.0.25 and
zero lint findings. The pinned native suite passed all 310 tests. Apple Clang
21.0.0 produced local x86-64 ELF files with
ld.lld and arm64 Mach-O dSYMs with dsymutil. The v5 fixtures include a header
from a second directory, file-register switches, and multiple sequences.
The mixed ELF combines v4 and v5 compilation units. Two single-unit ELF
variants re-encode only Clang's path fields to exercise inline strings and
`.debug_str`.

| Build | Images | Row starts matched | dwarfdump probes | addr2line probes |
| --- | ---: | ---: | ---: | ---: |
| DWARF 2 O0 | 2 | 27 | 190 | 182 |
| DWARF 3 O0 | 2 | 27 | 190 | 182 |
| DWARF 4 O0 | 2 | 27 | 190 | 182 |
| DWARF 4 O2 | 2 | 14 | 83 | 71 |
| DWARF 5 O0 | 2 | 35 | 253 | 243 |
| DWARF 5 O2 | 2 | 21 | 112 | 95 |
| Mixed v4 and v5 O0 ELF | 1 | 16 | 102 | 95 |
| Alternate v5 path forms, O0 ELF | 2 | 8 | 52 | 46 |
| Total | 15 | 175 | 1,172 | 1,096 |

LLVM 23.1.8 supplied both references. The harness checks file, line and
column at every byte covered by each dumped sequence, plus boundary and
unmapped probes. It checks source file and line independently through
`llvm-addr2line` at every mapped probe, and checks the order of the JSON
results, repeated PCs and decimal input. All comparisons passed.

The harness also cleared PF_X in v4 and v5 ELF images and observed null
at mapped PCs. Eighteen malformed or unsupported v5 checks and five
command rejections confirmed the expected exit status and empty stdout.
The v5 cases cover bad unit and header lengths, indexes, offset and
string encoding, unsupported forms and versions, missing and compressed
sections, address widths and overflow, and an unclosed sequence.

## Support limits

- Supports uncompressed DWARF32 line programs v2–5 in linked little-endian
  ELF64 and thin Mach-O64 images, including matching dSYMs. DWARF64, split
  DWARF, segmented addresses, multi-operation instructions, fat slice
  selection, automatic companion search and relocation processing are outside
  this lane.
- V5 uses the published standard fields described above and requires UTF-8
  names, a supported address width of 4 or 8, explicit set-address and
  end-sequence opcodes for live rows, and in-range file and directory
  references. Indexed string forms, vendor table descriptors and the
  obsolete v5 define-file opcode are unsupported.
- V2–4 continues to resolve paths from its legacy include directories.
  Compilation-unit DIE data, inline call stacks and source contents are
  outside the line-table reader. Point lookup omits Ghidra's persistent
  entries, length cap and overlapping-entry enumeration. Cross-unit overlaps,
  Ghidra headless comparison, timing and memory were outside this comparison.
