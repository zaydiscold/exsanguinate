# Bloodwork status

Updated: 2026-12-25, 05:23 PST

## Where it stands

| Stage | State |
|---|---|
| 1. Loaders | Works for ELF64, thin and fat Mach-O 64, PE: headers, sections, symbols, relocations, imports, exports. Missing: arm64e chained fixups, export addresses for Mach-O, typed JSON (it is a text envelope today). |
| 2. AArch64 decoder | Done as a decoder. Text is identical to LLVM 23.1.8 (`--mcpu=apple-m3`) on 4,500,000 of 4,500,000 real instruction words, and on 3,199,999 of 3,200,000 random words. The one difference, a reserved field in `xaflag`, was fixed; 600,000 fresh random words then gave none. |
| 2. x86-64 decoder | Done for everything up to AVX2, FMA and BMI. Text is identical to LLVM (Intel syntax) on 23,982 of 23,982 freshly compiled instructions and 1,364,768 instructions of system tools. |
| 2. `bw disasm` | ELF, Mach-O and PE, whole program or one function by name or address. Checked on Mach-O and one ELF object; no PE file has been run yet. |
| 4. Functions | Started: `bw functions`. Compared with Ghidra on four files, see `VERSUS-GHIDRA.md`. |
| 3, 5, 6 | Not started, apart from `bw strings`. |

The x86-64 check in full. On the system tools 39 instructions differ and 6,954 do not line up; the ones looked at are jump-table bytes read as code. On random bytes no length differs in 400,000 tries, but the text differs or is missing in about 0.7% of them: AMD-only FMA4, APX, AVX-VNNI, `movdiri` and similar are not supported, nor are AVX-512 and gathers. About 0.2% are near branches with a `66` prefix, where Intel and AMD disagree and we follow Intel.

Limits of the AArch64 check: SVE, SME and anything newer than the M3 are out of scope. Lines where LLVM prints only a different system register name are counted apart (752 to 793 per 800,000 random words), not as matches. Against Ghidra 12.0.3, 998,992 of 1,000,000 real words agree fully; the rest are named in `VERSUS-GHIDRA.md`. Capstone has not been compared.

No finding about Blood is confirmed yet.

## Files

- `source/apps/bw/`: the tool. `a64*.blood` is the AArch64 decoder, `x86*.blood` the x86-64 one, `main.blood` the commands.
- `source/apps/bw/image.blood` (one view of all three formats), `listing.blood`, `functions.blood`.
- `source/pkg/binfmt/`: the loader changes.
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

Intermediate language and lifters (stage 3), then control flow and cross-references. Left over from stage 1: arm64e chained fixups, typed JSON, loader cross-check scripts, a PE test file.
