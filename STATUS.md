# Bloodwork status

Updated: 2026-12-25, 06:05 PST

**Paused on disk space.** The Mac has 7.1 GB free and the floor for builds and tests is 8 GB. Nothing below marked "not built" has been compiled or run.

## Where it stands

| Stage | State |
|---|---|
| 1. Loaders | Works for ELF64, thin and fat Mach-O 64, PE: headers, sections, symbols, relocations, imports, exports. Missing: arm64e chained fixups, export addresses for Mach-O, typed JSON (it is a text envelope today). |
| 2. AArch64 decoder | Done as a decoder. Text is identical to LLVM 23.1.8 (`--mcpu=apple-m3`) on 4,500,000 of 4,500,000 real instruction words, and on 3,199,999 of 3,200,000 random words. The one difference, a reserved field in `xaflag`, was fixed; 600,000 fresh random words then gave none. |
| 2. x86-64 decoder | Done for everything up to AVX2, FMA and BMI. Text is identical to LLVM (Intel syntax) on 23,982 of 23,982 freshly compiled instructions and 1,364,768 instructions of system tools. |
| 2. `bw disasm` | ELF, Mach-O and PE, whole program or one function by name or address. Checked on Mach-O and one ELF object; no PE file has been run yet. |
| 4. Functions | Started: `bw functions`. Compared with Ghidra on four files, see `VERSUS-GHIDRA.md`. |
| 3. Intermediate language, both lifters | Done for integer, memory, control flow and scalar floating point. `bw lift FILE [PLACE]`. See the checks below. |
| 4. Control flow, 5. SSA | Written, **not built**: `flow.blood` (basic blocks) and `ssa.blood` (single assignment and simplification). No command uses them yet. |
| 5, 6 | Otherwise not started, apart from `bw strings`. |

The x86-64 check in full. On the system tools 39 instructions differ and 6,954 do not line up; the ones looked at are jump-table bytes read as code. On random bytes no length differs in 400,000 tries, but the text differs or is missing in about 0.7% of them: AMD-only FMA4, APX, AVX-VNNI, `movdiri` and similar are not supported, nor are AVX-512 and gathers. About 0.2% are near branches with a `66` prefix, where Intel and AMD disagree and we follow Intel.

## Lifter checks

| Lifter | Judge | Runs | Wrong | Not translated | Skipped |
|---|---|---|---|---|---|
| AArch64 | the Mac's own processor | 1,800,000 (half random, half real code) | 0 | 11,718 | 2,323 |
| x86-64 | Unicorn 2.1.4, code from `bash` | 180,000 | 0 | about 420 | about 6,200 |
| x86-64 | Unicorn 2.1.4, random instructions | 180,000 | 1 to 2 | not recorded here | not recorded here |

- AArch64: a further 1,909 runs differ only in the payload of a NaN. They are not counted as wrong.
- The x86-64 random misses were all one `cmpxchg` corner. It has since been fixed, but **the large random run has not been repeated on the fixed build**. A later 90,000-run check still showed one because it used an older binary.
- The checkers were checked: with one corruption in every record, no corrupted record passed as correct (20,000 for AArch64, 10,000 for x86-64).
- Where Unicorn and Rosetta disagree on results Intel leaves undefined (`bsf` and `bsr` of zero), we follow Unicorn. The x86 adjust flag is not tracked.
- No translation yet: most vector instructions, x87, MMX, all VEX forms, repeated string operations. In real programs that is 0 of 4,182 instructions in arm64 `ls`, 741 of 83,248 in `bw` itself, 120 of 4,106 in x86-64 `ls` and 389 of 121,196 in x86-64 `bash`.
- `cld` was made a no-op after the last build, so that one edit is not built either.
- The `apps/bw` tests (6 of 6) and the `pkg/binfmt` tests last ran before stage 3. The lifters have no tests of their own in the package yet.

Limits of the AArch64 check: SVE, SME and anything newer than the M3 are out of scope. Lines where LLVM prints only a different system register name are counted apart (752 to 793 per 800,000 random words), not as matches. Against Ghidra 12.0.3, 998,992 of 1,000,000 real words agree fully; the rest are named in `VERSUS-GHIDRA.md`. Capstone has not been compared.

No finding about Blood is confirmed yet.

## Files

- `source/apps/bw/`: the tool. `a64*.blood` is the AArch64 decoder, `x86*.blood` the x86-64 one, `main.blood` the commands.
- `source/apps/bw/image.blood` (one view of all three formats), `listing.blood`, `functions.blood`.
- `il.blood` (the language and its evaluator), `a64_lift.blood`, `x86_lift.blood`, `lift.blood` (`bw lift`), `il_run.blood` (interpreter and checker).
- `flow.blood`, `ssa.blood`: not built, see above.
- `source/pkg/binfmt/`: the loader changes.
- `harness/lift.sh SEEDS COUNT [WORDS]` with `a64_exec.c`: AArch64 lifter against the processor. `harness/xlift.sh SEEDS COUNT [RAW]` with `x86_exec.py`: x86-64 lifter against Unicorn. `harness/lift_plant.py` corrupts records.
- `harness/a64_diff.py BW SEED COUNT [--plant N] [--file PATH OFFSET]`: AArch64 against LLVM. `--plant` corrupts N lines, and the script must report exactly N.
- `harness/listing_diff.py BW FILE`, `harness/functions_diff.py`, `harness/ghidra_functions.sh`: whole-program listing against LLVM, function starts against Ghidra.
- `harness/x86_diff.py BW SEED COUNT [--plant N]`: x86-64 against LLVM, 16 random bytes at a time.
- `harness/x86_real.py BW FILE...`: x86-64 against LLVM on real programs.
- `harness/isa_len.py BW SEED COUNT`: the lengths from the library's own x86 scanner against LLVM.
- `harness/ghidra/ListWords.java` and `harness/ghidra_diff.py`: the AArch64 comparison with Ghidra.
- `harness/mirror.sh`: copies the working checkout into this folder.

## Reproduction

From a Blood checkout at `49c5ff1` with `source/` copied over it:

```sh
/Users/zaydk/Developer/blood-contributions/hunt/blood-dev build apps/bw -o /tmp/bw
/Users/zaydk/Developer/blood-contributions/hunt/blood-dev test pkg/binfmt/
python3 harness/a64_diff.py /tmp/bw 1 800000
```

Last package run: picked=181 executed=33 passed=181 failed=0 cached=148.

## Next

1. When there is disk space: build, repeat the large x86-64 random run, rerun the `apps/bw` and `pkg/binfmt` tests, add lifter tests.
2. Get `flow.blood` and `ssa.blood` to compile, then `bw cfg`, `bw xrefs` and jump tables, compared with Ghidra.
3. The decompiler.

Left over from stage 1: arm64e chained fixups, typed JSON, Mach-O export addresses, loader cross-check scripts, a PE test file.
