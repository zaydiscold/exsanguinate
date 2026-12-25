# Bloodwork status

Updated: 2026-12-25

## Current state

Learning and setup are in progress. No Bloodwork executable exists yet.

- Blood checkout: clean at `49c5ff1b9910ac41c56cf0a93a43067fa3b7c6e0`.
- Existing building blocks: `pkg/binfmt` parses ELF64, Mach-O 64, and PE; it exposes Mach-O fat slice selection, export-trie names, and PE import names. Chained-fixup commands are recorded but the chain data is not decoded. ELF dynamic symbols and relocation tables are not exposed.
- Judges found: Ghidra 12.0.3 headless, LLVM objdump 23.1.8, radare2 6.2.6, and uv 0.13.10.
- Root filesystem had 25,900,836 KiB available at the initial check.

## Next

Finish the 15-minute Blood learning block, then build stage 1 loaders under `apps/bw` and the supporting `pkg` modules in the Blood checkout. Keep this file and `VERSUS-GHIDRA.md` current at each runnable milestone.
