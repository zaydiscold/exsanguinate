# Bloodwork status

Updated: 2026-12-25

## Current state

Stage 1 has a runnable loader milestone. `bw info` reports ELF64, thin/fat Mach-O 64, and PE headers and sections. `bw symbols` reports ELF symbol rows, undefined symbols as imports, ELF REL/RELA rows, Mach-O dyld export names and linked libraries, and PE imports and named exports. PE exports include ordinals, target RVAs and forwarder strings. `--json` wraps the report text in valid JSON.

The JSON schema is still a text envelope, not typed records. Mach-O exports do not have resolved addresses in the listing, and arm64e chained-fixup decoding is not implemented. No comparable performance result has been measured.

- Source is mirrored under `source/`.
- Blood checkout: `49c5ff1b9910ac41c56cf0a93a43067fa3b7c6e0`.
- Latest `/tmp/bw` build: 294 KiB.
- Root filesystem last showed 14,412,392 KiB available, above the 8 GiB floor.

## Reproduction

From the Blood checkout:

```sh
/Users/zaydk/Developer/blood-contributions/hunt/blood-dev build apps/bw -o /tmp/bw
/tmp/bw info /bin/ls
/tmp/bw symbols /bin/ls
/tmp/bw --json symbols /bin/ls
/Users/zaydk/Developer/blood-contributions/hunt/blood-dev test pkg/binfmt/
```

The full package run reported `listed=0 picked=179 executed=28 passed=179 failed=0 skipped=0 refused=0 cached=151`. The app built successfully and emitted parseable JSON. `/bin/ls` produced its three Mach-O 64 slices. A locally compiled x86-64 ELF relocatable object showed the same relocation offsets and numeric kinds as `llvm-objdump -t -r`. `blood-dev check pkg/binfmt/` passed.

## Ghidra observation

Ghidra 12.0.3 headless imported and analyzed the same 2 KiB ELF object in 4.03 seconds, with 421,707,776 bytes maximum resident set size from `/usr/bin/time -l`. This includes Ghidra automatic analysis, while the current Blood command prints loader metadata only. The runs are not equivalent and do not establish a speed or memory edge. The temporary Ghidra project was removed.

## Next

Finish stage 1 with arm64e chained-fixup decoding, typed JSON output, and loader cross-check scripts. Then implement the AArch64 and x86-64 disassemblers and compare decode results with Capstone and LLVM before building the intermediate language.
