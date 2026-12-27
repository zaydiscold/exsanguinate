# Exsanguinate measurements

## Project and decompiler checkpoint on 2026-12-27

The [optimized executable](run/native-projects.txt) is 4,083,177 bytes. It passed 316 native tests with zero lint findings and [60 integrated checks](run/verification-projects.txt) with Ghidra 12.0.3 and offline Chromium. This build includes local history, the project comparison viewer, typed properties, program trees, CSV editing, layout comparisons, DWARF 5 line programs, hex export and GZF page edits. The earlier decode timings below belong to their original executable.

| Check | Earlier build | Project build |
|---|---:|---:|
| Eligible programs emitting C | 51 / 62 | 55 / 62 |
| Native text expectations matched | 148 / 530 | 169 / 530 |
| Native mismatches | 264 | 293 |
| Skipped text expectations | 118 | 68 |
| Refused programs | 11 | 7 |
| Stripped C starts found | 68 / 72 | 68 / 72 |
| Extra stripped C starts | 0 | 0 |

Four newly emitted programs exposed 50 more checks. Of those, 21 passed and 29 differed. [The fixture-by-fixture comparison](lanes/decomp-rules.md) found no lost passes. Ghidra’s C++ reference passed 528 of 530. Both tools missed the same four stripped starts.

All [1,072 recompiled configurations](run/roundtrip-projects.json) agreed on their comparable calls. Of 321,600 attempts, 321,062 agreed and 538 were skipped. The [processor comparison](run/sleigh-projects.txt) matched 1,734,473 lines. Ghidra independently reopened the resized and restored programs with 93 comments, six bookmarks and both memory blocks. The [packing tests](lanes/cparse.md#packing-comparison) preserved the byte layouts in Ghidra XML and lost the packing settings.

## Earlier measured build on 2026-12-27

Apple silicon, [Blood dev 0.0.25](https://github.com/anomalyco/blood/commit/2be9cb629007127ce459b0fe6cb4359863f5cc9d) and Ghidra 12.0.3. This checkpoint includes the project manager, bulk editing, fixed C prototype import and indexed copy return fix. It predates the subsequent project history, packing and data interchange changes. The [scorecard data](results.json) and [benchmark samples](run/matched-pgo.json) identify the executable by SHA-256.

The native command grew from 3,037,383 to 3,684,473 bytes (+21.3%). The earlier file matched its archived digest. Both sizes exclude Ghidra processor definitions and type archives. Ghidra's complete distribution contains many more tools. There is no equivalent whole-product size comparison.

### Identical assembly and raw p-code

The harness compiled the same [C source](../harness/bench_fixture.c) for two targets and repeated each text section to about 240 kB. It verified the entire listing for equality before timing and compared instruction counts, operation counts and checksums at every iteration. Both builds used O3 and profile-guided optimization trained on a different source. The [compiler log](run/native-2026-12-27.txt) records one stale profile warning, now [reported to Blood](https://github.com/anomalyco/blood/issues/9397).

| Input | Instructions | P-code ops | Blood | Ghidra C++ | Less time | Blood peak RSS | C++ peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| x86-64 | 69,052 | 466,950 | 29.744 ms | 48.600 ms | 38.8% | 21.85 MiB | 29.84 MiB |
| ARM64 | 59,925 | 309,495 | 39.739 ms | 52.100 ms | 23.7% | 21.86 MiB | 28.31 MiB |

Medians of ten alternating pairs. Time covers decoding, assembly formatting and raw p-code only. Memory is the median peak of the entire process in the same trials, including loading. This test excludes whole-program analysis, typed operands, register-use analysis, references, decompilation and the Java desktop. It measures two repeated inputs on one machine. The data cannot establish a speedup for all of Ghidra.

### Results and remaining differences

- The [native build](run/native-2026-12-27.txt) passed 310 tests and targeted lint. All 52 [integration checks](run/verification-2026-12-27.txt) passed across two invocations with the same executable. The first ran 51 checks before the scalar test driver stalled on its original C subprocess. A seekable input file fixed the test driver. The rerun compared all 52,620 results for each implementation and ran the two remaining coverage measurements.
- [Recompiled C](run/roundtrip-2026-12-27.json) agreed in 1,072 of 1,072 function configurations across 32 local libraries. There were 321,063 matching calls, with 537 of 321,600 attempts skipped when the original signaled or timed out. The harness flagged low variation for `mark` and `ptrdiff`. [Why the three former failures changed](lanes/returns.md).
- The native C printer matched 148 of 530 text expectations, up from 59. Of 62 eligible programs it emitted 51 and refused 11. There were 264 mismatches and 118 skipped checks. A further 17 programs were outside the eligible target pairs. The [C++ reference](lanes/decomp-rules.md) passed 528 of the same 530. The separate verdict reader agreeing with 597 C++ outcomes tests reporting only. The stock comparison lacked the Toy specification for skipnext2.
- Both tools recovered 68 of 72 known function starts across six stripped C builds and added zero. Both missed the same four starts. On two assembly examples the port recovered eight of eight with zero extras and Ghidra added one extra. These fixtures informed development.
- The [seeded processor check](run/sleigh-2026-12-27.txt) matched 1,734,473 lines on 148 processor and context pairs, including matching error cases. The stock driver passed 185 short listing comparisons separately.
- Ghidra logged an unsupported x86 `FunctionPurgeAnalysisCmd` operation on the XML fixtures. The tests verified the imported records and bytes. They establish no claim about purge analysis.

## Previous build on 2026-12-26

Local Apple silicon run on 2026-12-26. The compiler was built from [Blood dev](https://github.com/anomalyco/blood/commit/5e11782fa23cbb42e7aa2c9231b1ef63ef774d2f). The comparator used [Ghidra 12.0.3](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build). No paid data was used. The tested arm64 executable is 3,037,383 bytes. Its SHA-256 is recorded in [the stripped results](run/stripped.jsonl). Ghidra data files are external. A size ratio against the full distribution would compare different products.

### Equal work in the SLEIGH loop

Each run compiles [a separate C input](../harness/bench_fixture.c) to each target and repeats its text to roughly 240 kB. The harness first requires byte-for-byte identical full listings, lengths, assembly and raw p-code. Each timed iteration also checks instruction counts, operation counts and a rolling checksum. The figures are medians of ten alternating pairs. Both engines were trained on [a different scalar source](../harness/samples/scalar.c). Blood also exercised its program and workbench paths. The Ghidra engine used the original C++ sources and the same output adapter for both builds.

| Target | Instructions | P-code operations | Blood O3 PGO | C++ O3 PGO | Reduction |
|---|---:|---:|---:|---:|---:|
| x86-64 | 69,052 | 466,950 | 28.934 ms | 47.300 ms | 38.8% |
| ARM64 | 59,925 | 309,495 | 38.626 ms | 51.400 ms | 24.9% |

[Raw paired measurements](run/stock-pgo.timings) and [separate C++ O2 baseline](run/stock-judge.timings). Excludes JVM startup, loading, typed operand objects, register-use analysis, flow, references, decompilation and interactive work. The measurements support a claim about these two repeated inputs only. The timings cannot establish overall speed or memory superiority. The [compiler log](run/native.txt) includes an incomplete profile coverage warning. One stale function had a reported discarded-count bound of zero.

### Quality checks

- [Integration log](run/integration.txt) includes 37 passing suites and the detailed native C mismatches. Recompiling controlled functions gives 52,620 matching scalar results for each tool and 376,992 matching unsigned arithmetic results for the previous Exsanguinate build. Text checks are a separate test of emitted source.
- [Initial](stripped-baseline.jsonl) and [final](run/stripped.jsonl) stripped C measurements use the same source and six compiler configurations. Recovery rose from 50 to 68 of 72 starts. Both Ghidra and the final port missed the same four disconnected optimized functions, with zero extras. This source guided the changes. It is a regression fixture, not an independent estimate of accuracy.
- [Seeded comparison](run/sleigh.txt) covers 148 language and context combinations. The C++ driver uses [documented local changes](../harness/judge_patch.py) for these bytes. Matching failure statuses count as agreement. The stock catalog check separately produced 185 exact short comparisons.
- The XML loader test supplies an actual byte sidecar and compares Ghidra imports of the original and regenerated documents. Both contain the same 32 initialized bytes and two disjoint ranges. Both import the qualified name `outer::actual_name` as `actual_name` in Global. The exported XML retains the original spelling. No broader namespace fidelity is claimed.
- The [inventory](ghidra-inventory.json) counts 98 installed modules. A file count, a test pass rate and a share of the whole product answer different questions.

## Reproduce on the development Mac

Start from the root after the [release build](../README.md). Install the Ghidra headless prerequisites, Homebrew LLVM, LLD, Node, uv, Graphviz, Playwright with its Chromium headless shell, and Rosetta for x86-64 execution. The test runner uses a local Chromium installation. The example assumes a fresh directory without whitespace in its path.

```sh
G=/Applications/ghidra_12.0.3/Ghidra
W=$(mktemp -d)
S="$PWD/build/exsanguinate"
python3 -I harness/build.py --test --lint --pgo
python3 -B harness/ghidra_inventory.py --check
zsh harness/ghidra_engine.sh "$W/gd2"
zsh harness/stock_judge.sh "$W/gd2"
python3 -B harness/languages.py > "$W/newlangs.tsv"
python3 -B harness/train.py --inputs "$W/train"
zsh harness/stock_pgo.sh "$W"
python3 -B harness/sleigh_bench.py "$S" "$W/gd2/stock-pgo" "$G/Processors" --memory --json build/matched-pgo.json
python3 -B harness/sleigh_bench.py "$S" "$W/gd2/stock-judge" "$G/Processors"
zsh harness/build_judge.sh "$W/jp"
python3 -B harness/sla_compare.py "$S" "$W/jp/slajudge" "$W/newlangs.tsv" 4096 26
python3 -B harness/verify.py "$S" --gd "$W/gd2" --headless
python3 -I harness/roundtrip_matrix.py "$S" --json build/roundtrip.json
```

The saved run additionally used `--extra-gzf` with a synthetic packed program and `GZF_FIXTURE` for editor testing. Without those optional inputs the database check uses the 16 installed type archives and the browser skips the extra archive interaction. Native GZF checks still create a fresh Ghidra program.

## What the comparison projects actually demonstrate

The [original post](https://x.com/i2cjak/status/2136608231178821972) points to a useful way to demonstrate a port. [KiCad Blood](https://github.com/BackplaneWorks/kicad-blood/blob/6f6ee3b4562f21e2ffcaa7175d22b6e5a9e38fd0/README.md#L3-L30) separates Blood board and schematic functionality from a Rust interface and an optional bridge. Its [parity matrix](https://github.com/BackplaneWorks/kicad-blood/blob/6f6ee3b4562f21e2ffcaa7175d22b6e5a9e38fd0/PARITY_MATRIX.md#L167-L184) scopes the headline speed measurement to version reporting. For Exsanguinate the demonstration runs a real decode and p-code workload. [rz-ghidra](https://github.com/rizinorg/rz-ghidra) and [r2ghidra](https://github.com/radareorg/r2ghidra) show how to reuse Ghidra's native C++ without JVM startup. Those implementations informed the choice of an independent native comparator. The Exsanguinate executable implements its own engine in Blood.
