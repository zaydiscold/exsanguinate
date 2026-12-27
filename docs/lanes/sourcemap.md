# Exsanguinate source map

Run `build/exsanguinate sourcemap IMAGE ADDRESS [ADDRESS ...]` with decimal or
0x-prefixed link-time virtual addresses. Subtract any runtime slide first. For a
Mac build, pass the matching dSYM's inner DWARF file. The command reads the
line tables once and returns a JSON array in argument order, including repeats.

```sh
python3 -I harness/build.py
python3 -I harness/sourcemap_check.py build/exsanguinate
```

A one-file smoke check using a disposable directory under build follows.

```sh
(
  set -eu
  work=$(mktemp -d build/debug-lines.XXXXXX)
  trap 'rm -rf "$work"' EXIT
  printf 'int main(void) { return 7; }\n' > "$work/demo.c"
  clang -target x86_64-linux-gnu -gdwarf-4 -c "$work/demo.c" -o "$work/demo.o"
  ld.lld -e main "$work/demo.o" -o "$work/demo"
  pc=$(/opt/homebrew/opt/llvm/bin/llvm-dwarfdump --debug-line "$work/demo" | awk '/^0x/ {print $1; exit}')
  build/exsanguinate sourcemap "$work/demo" "$pc" 0
)
```

A mapped result has the form
`{"address":"0x201160","source":{"file":"demo.c","line":1,"column":0}}`.
Unmapped PCs, non-executable addresses, unknown lines and ignored paths return
`"source":null`. Exit 1 indicates an unsupported image or unreadable line table.
Usage, address syntax and I/O errors return 2.

## Reference and scope

Adapted the executable-memory and source-file filtering workflow from Ghidra
12.0.3 `Base/ghidra/app/util/bin/format/dwarf/DWARFImporter.java` (Apache-2.0).
Blood's binfmt reader decodes line programs and resolves half-open instruction
ranges. End markers close sequences. The last row wins at a repeated address.
The filter checks the requested PC against executable segments. Ghidra instead
checks row starts against its program memory map and stores source entries.

## Comparison on 2026-12-27

The isolated build used Blood 0.0.25. The harness compiles two local C files
with Apple clang 21.0.0, links x86-64 ELF with ld.lld and generates arm64
Mach-O dSYMs with dsymutil. It expands llvm-dwarfdump 23.1.8 line sequences
and compares file, line and column at every covered byte, plus boundary and
unmapped probes. Counts below are distinct row addresses per image, excluding
end markers. The harness also checks order, repeated PCs and decimal input.

| Build | ELF correct | dSYM correct | Omitted | Wrong | Distinct probes |
| --- | ---: | ---: | ---: | ---: | ---: |
| DWARF 2 O0 | 12 | 15 | 0 | 0 | 190 |
| DWARF 3 O0 | 12 | 15 | 0 | 0 | 190 |
| DWARF 4 O0 | 12 | 15 | 0 | 0 | 190 |
| DWARF 4 O2 | 6 | 8 | 0 | 0 | 83 |
| Total | 42 | 53 | 0 | 0 | 653 |

All 653 probes matched. Clearing PF_X on the local ELF yielded null at a
previously mapped PC. DWARF 5, a relocatable object, C text, a malformed batch
and missing arguments all failed with the expected status and empty stdout.
No Ghidra headless comparison, timing or memory measurement was performed.

## Gaps

1. Only uncompressed DWARF32 line programs v2–4 in linked little-endian ELF64
   and thin Mach-O64 images are supported. No DWARF 5, DWARF64, fat slice
   selection, automatic companion search or relocation processing.
2. Paths use the line header's include directories. Compilation directories,
   file checksums, inline call stacks and source contents are unresolved.
3. Point lookup omits Ghidra's persistent entries, length cap, overlapping
   entry enumeration and warning reports. Cross-unit overlaps and malformed
   sequences were not judged. Line zero is treated as unknown.
