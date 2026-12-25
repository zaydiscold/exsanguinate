# Bloodwork status

Updated: 2026-12-25

## Current state

Stage 1 has a runnable loader milestone. `bw info` reports ELF64, thin/fat Mach-O 64, and PE headers and sections. `bw symbols` reports ELF symbol rows, Mach-O dyld export names and linked libraries, and PE imports. The ELF parser additions expose bounded symbol and REL/RELA rows. The Mach-O parser already exposes fat slices and export-trie names.

The PE export-directory reader, arm64e chained-fixup decoding, text and JSON output are still incomplete. No comparative performance result has been measured yet.

- Source of the milestone is mirrored under `source/`.
- Blood checkout: `49c5ff1b9910ac41c56cf0a93a43067fa3b7c6e0`.
- Latest `/tmp/bw` build: 294 KiB.
- Root filesystem currently had over 16 GiB available at the last check, above the 8 GiB floor.

## Reproduction

From the Blood checkout:

```sh
/Users/zaydk/Developer/blood-contributions/hunt/blood-dev build apps/bw -o /tmp/bw
/tmp/bw info /bin/ls
/tmp/bw symbols /bin/ls
/Users/zaydk/Developer/blood-contributions/hunt/blood-dev test pkg/binfmt/
```

The last package run reported `listed=0 picked=178 executed=178 passed=178 failed=0 skipped=0 refused=0`. `/bin/ls` produced three Mach-O 64 slice sections and one exported name plus its linked libraries per slice.

## Next

Finish stage 1: add PE exports and ELF/Mach-O symbol addresses and imports where available, arm64e chained fixups, and JSON output. Then add loader fixtures and compare loader facts against Ghidra 12.0.3 headless. Keep any speed claims out of the comparison until both tools process the same input and the timings are recorded.
