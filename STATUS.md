# Exsanguinate prototype status

This December 25, 2026 status update (11:04 PST) describes the first prototype, then called Bloodwork and run as `bw`. At 12:05 PST that day, the project took the name Sanguinate and shifted to porting all of Ghidra from source. See the [current Exsanguinate build](README.md), [measurements](docs/compatibility.md) and [roadmap](PLAN.md).

In the prototype round trip, C recompiled with Clang behaved like the original function in 1,069 of 1,072 cases. See [Decompiler checks](#decompiler-checks) for the test inputs and limits.

## Where it stands

| Stage | State |
|---|---|
| 1. Loaders | Works for ELF64, thin and fat Mach-O 64, PE: headers, sections, symbols, relocations, imports, exports. PE exports and delay-loaded DLLs are read too. Missing: arm64e chained fixups, export addresses for Mach-O, typed JSON (it is a text envelope today). |
| 2. AArch64 decoder | Done as a decoder. Text is identical to LLVM 23.1.8 (`--mcpu=apple-m3`) on 4,500,000 of 4,500,000 real instruction words, and on 3,199,999 of 3,200,000 random words. The one difference, a reserved field in `xaflag`, was fixed; 600,000 fresh random words then gave none. |
| 2. x86-64 decoder | Done for everything up to AVX2, FMA and BMI. Text is identical to LLVM (Intel syntax) on 23,982 of 23,982 freshly compiled instructions and 1,364,768 instructions of system tools. |
| 2. `bw disasm` | ELF, Mach-O and PE, whole program or one function by name or address. Checked on Mach-O, ELF and one small PE file. |
| 3. Intermediate language, both lifters | Done for integer, memory, control flow and scalar floating point. `bw lift FILE [PLACE]`. See the checks below. |
| 4. Analysis | Done: function starts, basic blocks, jump tables, functions that never return, stack slots, signatures (integer, float, two-register results, printf-style calls, stack arguments). Cross-references agree with Ghidra on nearly every call. Commands `functions`, `cfg`, `ssa`, `sigs`, `xrefs`. In stripped files with no function list, `sweep.blood` finds 99% of the functions on two unseen Blood builds and 95% on two small C ones ([prototype comparison](VERSUS-GHIDRA.md)). ELF import stubs get their names. C++ and Rust symbol names are read (see "Symbol names"). Missing: pointers stored in data, Swift names. |
| 5. Decompiler | Works: `bw decomp FILE [NAME or ADDRESS]`. Prints C that compiles. A function it cannot vouch for is marked `not complete` with the reason. x86-64 Windows functions are always marked, because their argument registers are not supported yet. |
| 6. The tool | `info`, `symbols`, `strings`, `functions`, `disasm`, `lift`, `cfg`, `ssa`, `sigs`, `xrefs`, `decomp`, `names`, and `analyze`, which writes everything about one file as a single JSON document (see "Project file"). Missing: JSON for the single commands, a text interface, reading a project file back in. |

The x86-64 check in full. On the system tools 39 instructions differ and 6,954 do not line up; the ones looked at are jump-table bytes read as code. On random bytes no length differs in 400,000 tries, but the text differs or is missing in about 0.7% of them: AMD-only FMA4, APX, AVX-VNNI, `movdiri` and similar are not supported, nor are AVX-512 and gathers. About 0.2% are near branches with a `66` prefix, where Intel and AMD disagree and we follow Intel.

## Lifter checks

| Lifter | Judge | Runs | Wrong | Not translated | Skipped |
|---|---|---|---|---|---|
| AArch64 | the Mac's own processor | 1,800,000 (half random, half real code) | 0 | 11,718 | 2,323 |
| x86-64 | Unicorn 2.1.4, code from `bash` | 210,000 | 0 | about 420 in the first 180,000 | about 6,200 in the first 180,000 |
| x86-64 | Unicorn 2.1.4, random instructions, fresh seeds after the last fix | 240,000 | 0 | 5,380 in the last 60,000 | 945 in the last 60,000 |

- AArch64: a further 1,909 runs differ only in the payload of a NaN. They are not counted as wrong.
- The checkers were checked: with one corruption in every record, no corrupted record passed as correct (20,000 for AArch64, 10,000 for x86-64).
- Where Unicorn and Rosetta disagree on results Intel leaves undefined (`bsf` and `bsr` of zero), we follow Unicorn. The x86 adjust flag is not tracked.
- No translation yet: most vector instructions, x87, MMX, all VEX forms, repeated string operations. In real programs that is 0 of 4,182 instructions in arm64 `ls`, 741 of 83,248 in `bw` itself, 120 of 4,106 in x86-64 `ls` and 389 of 121,196 in x86-64 `bash`.
- These runs came before the last decompiler changes, which did not touch the lifters.
- 85 instructions with two input sets each, answers from Unicorn, are now package tests (`lift_tests.blood`, written by `harness/lift_rows.py`).

Limits of the AArch64 check: SVE, SME and anything newer than the M3 are out of scope. Lines where LLVM prints only a different system register name are counted apart (752 to 793 per 800,000 random words), not as matches. Against Ghidra 12.0.3, 998,992 of 1,000,000 real words agree fully; the rest are named in the [prototype comparison](VERSUS-GHIDRA.md). Capstone has not been compared.

## Decompiler checks

The judge (`harness/roundtrip.py`) decompiles each function of a small library, compiles the C with clang, and runs both versions on the same random inputs. It compares the return value, 64 KB of memory and the library's global variables. Each of 134 C functions is built for two processors at four optimisation levels (`-O0`, `-O1`, `-O2`, `-Os`), 300 inputs each. x86-64 code runs under Rosetta.

| Source | Functions | Cases | Agree | Differ |
|---|---:|---:|---:|---:|
| `s.c` | 58 | 464 | 461 | 3 |
| `u.c` | 51 | 408 | 408 | 0 |
| `v.c` (printf, callbacks, two results) | 15 | 120 | 120 | 0 |
| `w.c` (up to 12 arguments) | 10 | 80 | 80 | 0 |

- The 3 are `cpy` on arm64. It returns its first argument, and its machine code is identical to a function that returns nothing, so the result cannot be seen from the function alone.
- **These are the numbers after fixing what the tests showed.** On first contact, before any fix, `u.c` agreed in 375 of 408 cases (some of the misses were faults of the judge) and `w.c` in 77 of 80, with the other 3 missing from the output and none wrong.
- `ptrdiff` only ever saw one distinct result, so its 8 cases say little.
- The judge was judged: with one operator changed in every function that has one, it noticed 986 of 989. The three it missed (`heap_sort` twice, `rle` once) look harmless on reading; `rle` is not fully explained. In 83 cases there was no operator to change.
- An earlier version of the judge passed only 6 integer arguments, so its result for the 10-argument `manyargs` meant little. That is fixed and included above.
- The builds have the compiler's automatic vectorisation switched off.
- The functions are small and were written for this test. No structs passed by value beyond two registers, no exceptions, no threads.

On whole programs nothing was run. "Complete" only means the tool found no reason to distrust its own output:

| File | Functions | Complete | Time |
|---|---:|---:|---:|
| `ls`, arm64e | 50 | 49 | 0.03 s |
| `ls`, x86-64 | 50 | 46 | 0.03 s |
| `bash`, x86-64 | 1,614 | 1,532 | 1.2 s |
| `bw`, arm64 (our own tool) | 541 | 391 | 0.6 s |

Import stubs are left out. In `bw` the main reasons are Blood functions that return three or more registers (77), which C cannot express, two results (26), and vector instructions with no translation (23). In `bash`: arguments not found (32) and the caller's stack (30).

## Symbol names

`demangle_cpp.blood` reads C++ names (`_Z`), `demangle_rust.blood` Rust v0 names (`_R`). `functions` and `decomp` show them. The judge is `llvm-cxxfilt` 23.1.8, compared character by character (`harness/names_diff.py`).

| Names | LLVM reads | Same | We gave up | Different | Only we read |
|---|---:|---:|---:|---:|---:|
| C++, LLVM's own libraries (used while writing) | 297,640 | 297,640 | 0 | 0 | 44 |
| C++, 196 other libraries, first contact | 1,668,432 | 1,667,505 | 905 | 22 | 328 |
| C++, the same 196, after fixes | 1,668,432 | 1,668,091 | 334 | 7 | 328 |
| Rust v0, compiler library 1.100 | 81,174 | 81,174 | 0 | 0 | 0 |
| Rust compiler library 1.89 (v0 and C++), first contact | 127,420 | 127,420 | 0 | 0 | 19 |

- Of the 7 that differ, the 4 looked at are cases where LLVM prints a type with unbalanced brackets, `(*>`, and we print the whole type.
- Given up on: `requires` clauses, Objective-C protocol types, lambdas with written-out template parameters, module names.
- 1,100,000 names with random damage: no crash.
- "Only we read" is not checked by anyone else; the ones looked at made sense.
- The Rust reader follows LLVM's rules, so a mistake shared with LLVM would not show.

## Project file

`bw analyze FILE` prints one JSON document: format, processor, entry point, memory regions, every function (address, end, name, readable name, arguments, result, blocks, references, C code, and the reason when the C is not complete) and the strings. The field `bloodwork_project` is the format version, now 1. `harness/project_check.py` checks that the document is valid JSON and says the same as the separate commands. On six files (`ls` for both processors, `bash`, `bw` itself, a stripped ELF library and a small PE) there was no difference; `bash` gives 9.0 MB in 1.4 seconds, with other work running on the machine. Import stubs are listed without their one jump.

A name taken from a damaged or hostile file cannot break out of its comment in the printed C: control characters and a trailing backslash become `?`.

## Damaged files

`harness/mutate.py` flips bytes in ELF, Mach-O and PE files and runs the tool on them: 4,800 runs of `info`, `symbols` and `functions`, 2,500 of `disasm`, `xrefs` and `decomp`. It found five overflow traps, all in `apps/bw` and none in Blood's library. Repeated after the function sweep was added, with fresh damage, in 2,500 and 1,500 runs. That found one more fault, in `decomp`: a damaged stack offset was read as billions of arguments and used up memory. It is fixed and has a test; a further 7,800 runs of `disasm`, `xrefs` and `decomp` were clean.

## Findings about Blood

The original report directories below are historical references. The [Blood findings](FINDINGS.md) page links to the upstream issues.

- `hunt/r4-bw/01-while-true-body`, posted as #5743.
- `hunt/r4-bw/02-later-read-four-errors`, posted as #5832.
- `hunt/r4-bw/03-profile-trap-advice`, posted as #5971: `blood profile` labels all traps of a loop after the first one and advises slicing even for overflow checks. With a patch.
- `hunt/r4-bw/04-macos-four-tls-calls`, posted as #5952: on macOS a small allocation makes four thread-local lookups. With one, an allocation loop runs 1.24 times as fast and `bw names` 1.06; `bw decomp` does not change. Prototype only, no source patch.
- `hunt/r4-bw/05-binfmt-elf-symbols`, posted as #5990: symbols and relocations of ELF files. With a patch.
- `hunt/r4-bw/06-binfmt-pe-exports`, posted as #5991: exports of Windows DLLs. With a patch.
- `hunt/r4-bw/07-binfmt-macho-limits`, posted as #6010: fixed limits refuse valid large Mach-O libraries. With a patch.
- `hunt/r4-bw/08-binfmt-delay-imports`, posted as #6062: the release check misses delay-loaded DLLs. With a patch.
- Looked at and dropped: a faster `Bytes.push_hex` (2.1 to 2.3 times as fast at 16 digits, 1.3 at 8, but 1.4 times slower at 2).

## Many files, large files

| Check | Result |
|---|---|
| `info` and `symbols` on 1,578 system programs | no crash, nothing refused |
| `info`, `symbols`, `strings`, `functions` on 14 large files | no crash; `functions` took 3 to 33 s before the change below |
| `functions disasm cfg xrefs decomp analyze ssa sigs` on 220 files under 1 MB (Mach-O, ELF, PE) | 1,760 runs, no crash or timeout; the 14 refusals are two 32-bit files |
| Mach-O export names against `dyld_info` and `nm`, 7,101 files | 1,809,304 of 1,809,304 agree (with the patch of #6010) |
| Archive members against `llvm-ar`, 5,309 archives | 486,213 of 486,213 agree |
| ELF libraries, soname, GLIBC versions against `llvm-readelf` | 215 of 215 files agree |
| PE imports, normal and delay-loaded, against `llvm-readobj` | 112 of 112 files agree |
| PE checksums | 110 of 110 files agree |
| Homebrew files signed again by `pkg/binfmt`, against `codesign -v --strict` | 150 of 150 pass |
| DWARF 2 to 4 line tables against `llvm-dwarfdump` | 48 of 48 files, 27,759 rows agree |

Against LLVM on `libclang-cpp` (72 MB), user time and peak memory: listing the code 0.49 s and 104 MB against 5.86 s and 121 MB; names 0.00 s and 90 MB against 0.17 s and 98 MB; strings 0.29 s and 181 MB against 0.12 s and 93 MB (ours also looks for UTF-16).

### What the analysis costs

The second run started with the build in the "before" columns. User time in seconds, on a busy machine; `qsv` is a median of 3, everything else a single run.

| `bw functions` | Before | After |
|---|---:|---:|
| `qsv` | 12.2 | 1.97 |
| Godot | 29.75 | 1.32 |
| Blender | 19.84 | 1.67 |
| `mise` | 19.76 | 2.46 |
| `deno` | 18.63 | 1.61 |
| `pandoc` | 17.66 | 1.43 |
| `trivy` | 16.00 | 1.76 |
| libLLVM | 15.68 | 1.61 |
| OrcaSlicer | 12.41 | 1.68 |
| libtorch_cpu | 11.55 | 1.70 |
| libMLIR | 10.13 | 1.62 |
| libmergedlo | 9.31 | 1.20 |
| libclang-cpp | 3.05 | 0.70 |
| libwireshark | 2.86 | 0.24 |

| `bw decomp` | Before | After |
|---|---:|---:|
| `rg`, 6.6 MB | 4.56 s, 789 MB | 2.78 s, 340 MB |
| `nvim`, 4.4 MB | 10.45 s, 1,099 MB | 4.16 s, 409 MB |
| `git`, 3.8 MB | 5.24 s, 1,056 MB | 3.22 s, 341 MB |
| 220 files under 1 MB, together | 17.3 s | 10.3 s |

`bw analyze` on the same 220 files went from 24.4 s to 10.7 s, and its highest memory use from 905 to 122 MB.

What changed: the text of an instruction is only written when it is printed; whether a function returns is found in one walk; later rounds look only at functions whose callees changed; the signatures of the whole program are no longer copied for each decompiled function; the value graphs of a program are packed before they are kept; `analyze` no longer analyses a function again for its C, its blocks and its references.

The worst case was one function of 140 blocks in a 330 KB Python library, a loop unrolled 55 times. It made 2.7 million values, because a simplification that did not work out left its trial nodes behind and the next pass simplified those too. They are dropped now. For that library `decomp` went from 3.3 s and 901 MB to 0.34 s and 104 MB, `cfg` from 635 MB to 29 MB. (An earlier version of this file blamed the results of calls. That was wrong.)

Every output was compared before and after, on the 220 files and on `rg`, `nvim` and `git`: the content is the same everywhere, and in some files the numbers in names like `v123` moved. For the 32 builds of the round trip the C is the same as before, and 40 cases of `w.c` run again all agree.

## Files

- `source/apps/bw/`: the tool. `a64*.blood` is the AArch64 decoder, `x86*.blood` the x86-64 one, `main.blood` the commands.
- `source/apps/bw/image.blood` (one view of all three formats), `listing.blood`, `functions.blood`.
- `il.blood` (the language and its evaluator), `a64_lift.blood`, `x86_lift.blood`, `lift.blood` (`bw lift`), `il_run.blood` (interpreter and checker).
- `flow.blood` (blocks), `tables.blood` (jump tables, no-return), `ssa.blood` (single assignment, simplification), `sig.blood` (signatures, call arguments), `cexpr.blood` and `decomp.blood` (C output), `cfg.blood` (listings), `lift_tests.blood` (tests for all of these), `xrefs.blood`, `sweep.blood` (functions in stripped files), `demangle.blood`, `demangle_cpp.blood`, `demangle_rust.blood` (symbol names), `project.blood` (the JSON document).
- `source/pkg/binfmt/`: the loader changes.
- `harness/lift.sh SEEDS COUNT [WORDS]` with `a64_exec.c`: AArch64 lifter against the processor. `harness/xlift.sh SEEDS COUNT [RAW]` with `x86_exec.py`: x86-64 lifter against Unicorn. `harness/lift_plant.py` corrupts records.
- `harness/a64_diff.py BW SEED COUNT [--plant N] [--file PATH OFFSET]`: AArch64 against LLVM. `--plant` corrupts N lines, and the script must report exactly N.
- `harness/listing_diff.py BW FILE`, `harness/functions_diff.py`, `harness/ghidra_functions.sh`: whole-program listing against LLVM, function starts against Ghidra.
- `harness/x86_diff.py BW SEED COUNT [--plant N]`: x86-64 against LLVM, 16 random bytes at a time.
- `harness/x86_real.py BW FILE...`: x86-64 against LLVM on real programs.
- `harness/isa_len.py BW SEED COUNT`: the lengths from the library's own x86 scanner against LLVM.
- `harness/ghidra/ListWords.java` and `harness/ghidra_diff.py`: the AArch64 comparison with Ghidra.
- `harness/rtp.sh TRIALS NAME...`: the round trip on eight builds each; `X=--plant` plants a fault in every function. Sources in `harness/samples/`.
- `harness/whole.sh`: completeness on whole programs. `harness/blocks_diff.py`, `harness/tables_diff.py`, `harness/ghidra_blocks.sh`: blocks and jump tables against Ghidra. `harness/refs_diff.py`, `harness/ghidra_refs.sh`: cross-references. `harness/starts_truth.py`, `harness/starts_diff.py`: function starts in stripped files. `harness/mutate.py`: damaged files. `harness/names_diff.py`, `harness/names_mutate.py`: symbol names against LLVM, whole and damaged. `harness/project_check.py`: the JSON document against the text commands.
- `harness/sweephash.py`, `harness/sweepcmp.py`, `harness/renum.py`: time, memory and output of many files, before and after a change; `renum.py` ignores value numbers. `harness/ar_diff.py`, `dyn_diff.py`, `sum_diff.py`, `sign_diff.py`, `lines_diff.py`, `delay_mutate.py`: the loader checks above.
- `harness/mirror.sh`: the prototype used this helper to copy source into the project. It was removed from later checkouts.

## Reproduction

The original commands used a Blood checkout at `49c5ff1` with the prototype’s `source/` overlay copied over it. The prototype snapshot is in this repository’s history at `78400ea`.

```sh
blood-dev-head build apps/bw -o /tmp/bw
blood-dev-head test pkg/binfmt/
python3 harness/a64_diff.py /tmp/bw 1 800000
```

Last package runs: `apps/bw` 21 of 21, `pkg/binfmt` 186 of 186 (all four patches), both with the verdict cache off.

## Next

The prototype update listed the following open work.

1. Arguments in x86-64 Windows functions.
2. JSON for the single commands, and reading a project file back in.
3. Decompiler: vector instructions, clearer names and loops, pointer and struct types, and a fair comparison with Ghidra's decompiler.

Left over from stage 1: arm64e chained fixups, typed JSON, Mach-O export addresses, loader cross-check scripts, a larger PE test.
