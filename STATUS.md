# Bloodwork status

Updated: 2026-12-25, 05:23 PST

## Where it stands

| Stage | State |
|---|---|
| 1. Loaders | Works for ELF64, thin and fat Mach-O 64, PE: headers, sections, symbols, relocations, imports, exports. Missing: arm64e chained fixups, export addresses for Mach-O, typed JSON (it is a text envelope today). |
| 2. AArch64 decoder | Done as a decoder. Text is identical to LLVM 23.1.8 (`--mcpu=apple-m3`) on 4,500,000 of 4,500,000 real instruction words, and on 3,199,999 of 3,200,000 random words. The one difference, a reserved field in `xaflag`, was edited afterwards and has not been rerun. |
| 2. x86-64 decoder | Compiles; the first run stopped on a bug of ours, now fixed. No agreement figure yet. EVEX (AVX-512) and gathers are left out on purpose. |
| 2. `bw disasm` | Still calls the old small decoder, ELF `.text` only. The new decoders are reachable only through the harness commands `a64-words`, `x86-slots`, `x86-raw`. |
| 3 to 6 | Not started. |

Limits of the AArch64 check: SVE, SME and anything newer than the M3 are out of scope. Lines where LLVM prints only a different system register name are counted apart (752 to 793 per 800,000 random words), not as matches. Against Ghidra 12.0.3, 998,992 of 1,000,000 real words agree fully; the rest are named in `VERSUS-GHIDRA.md`. Capstone has not been compared.

No finding about Blood is confirmed yet.

## Files

- `source/apps/bw/`: the tool. `a64*.blood` is the AArch64 decoder, `x86*.blood` the x86-64 one, `main.blood` the commands.
- `source/pkg/binfmt/`: the loader changes. `aarch64_disasm*.blood` is the old decoder, to be removed once `bw disasm` moves over.
- `harness/a64_diff.py BW SEED COUNT [--plant N] [--file PATH OFFSET]`: AArch64 against LLVM. `--plant` corrupts N lines, and the script must report exactly N.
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

## Ghidra observation

Ghidra 12.0.3 headless imported and analyzed the same 2 KiB ELF object in 4.03 seconds, with 421,707,776 bytes maximum resident set size from `/usr/bin/time -l`. This includes Ghidra automatic analysis, while the current Blood command prints loader metadata only. The runs are not equivalent and do not establish a speed or memory edge. The temporary Ghidra project was removed.

## Next

Finish stage 1 with arm64e chained-fixup decoding, typed JSON output, and loader cross-check scripts. Then implement the AArch64 and x86-64 disassemblers and compare decode results with Capstone and LLVM before building the intermediate language.
