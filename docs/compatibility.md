# Exsanguinate measurements

## Core comparison

On 2026-12-27, the [optimized build](run/native-core.txt) passed 351 native tests, targeted lint and [89 integrated suites](run/verification-core.txt). The Apple silicon executable grew from 4,315,513 bytes to 5,128,009 bytes, an increase of 18.8%. Both sizes exclude processor definitions and type archives. The compiler reported zero stale profiles and 2,196 unprofiled functions. Training exercises a subset of the application.

[![Native C text matches before and after the changes, alongside Ghidra](assets/native-c.svg)](run/native-changes.json)

| What was compared | Result | Boundary |
|---|---|---|
| [C text on Ghidra’s XML programs](run/native-changes.json) | 373 matches, 114 mismatches, 43 skipped | The same matcher evaluated both sets of C output. All 169 old matches survived. The 204 gains include 30 union, 14 stack string and 14 floating-point expectations. |
| Native C coverage | 57 of 62 eligible programs emitted C | Five were refused. Another 17 of the 79 fixtures fall outside the selected language pairs. |
| [Recompiled output](run/roundtrip-core.json) | 1,072 configurations agreed on 321,062 calls | Four local sources, two architectures and four optimization settings. The original program signaled or timed out on 538 other attempts. Those attempts contribute no agreement. |
| Stripped C programs | Each tool found 68 of 72 known function starts and zero extras | Both missed the same four disconnected starts. The six builds come from a single source. |
| [Twelve compiled targets](run/listings-core.json) | 3,489,224 identical lines of assembly and raw p-code | Each comparison uses a repeated sample. The input and output digests match the [earlier run](run/listings-12.json). |
| [Processor and context pairs](run/sleigh-core.txt) | 148 of 148 matched across 1,734,473 lines | Includes matching error records and undecodable positions. |
| [Ghidra 12.2 interchange](run/current-core.txt) | 16 type archives, 277 tables and 1,009,338 records counted | Java also reopened the edited program. The comparison checked 1,711 memory references, comments, bookmarks and 64 initialized bytes. |

The full [module map](progress.md#module-map) uses Ghidra 12.0.3. The [12.2 checks](lanes/current-ghidra.md) are separate interoperability tests. An equal C spelling does not prove execution agreement, and compiled examples do not establish general decompiler parity. For example, one wide string uses a different literal prefix to preserve the original two-byte elements on a system with four-byte `wchar_t`. The [typed C checks](lanes/native-enums.md) record that mismatch.

### Repeat the comparison

Use the prerequisites and reference engine below. `PREVIOUS` points to a preserved build of the previous reviewed snapshot. The [per-expectation report](run/native-changes.json) records both executable digests. The comparison exits unsuccessfully if any earlier match disappears.

```sh
python3 -I harness/build.py --test --lint --pgo
S=build/exsanguinate
python3 -I harness/decompiler_native_check.py "$S" --fixtures "$W/gd2/datatests" \
  --baseline "$PREVIOUS" --changes build/native-changes.json
python3 -B harness/verify.py "$S" --gd "$W/gd2" --jobs 3 --headless --extra-gzf "$EXTRA_GZF"
python3 -I harness/roundtrip_matrix.py "$S" --json build/roundtrip-core.json
python3 -B harness/sleigh_bench.py "$S" "$W/gd2/stock-pgo" "$G/Processors" \
  --extended --compare-only --json build/listings-core.json
```

Set `EXTRA_GZF` to an additional packed program for the database and mixed collection comparisons. Without a local sample, omit that option. To repeat the current-version checks, see [the installation-specific commands](lanes/current-ghidra.md) and [processor catalog commands](lanes/languages.md).

### Timing provenance

The shared host was busy during the core comparison. The following timing samples belong to the previous executable, identified by its [recorded digest](run/release-decode.json). The new build reproduced the listings. Its speed under comparable conditions remains unmeasured. Whole-process numbers printed incidentally by integration tests include different startup and output work and are excluded from the chart.

## Reviewed transfers and project scripting on 2026-12-27

Tested on Apple silicon with [Blood dev 0.0.25](https://github.com/anomalyco/blood/commit/2be9cb629007127ce459b0fe6cb4359863f5cc9d) and Ghidra 12.0.3. The executable is 4,315,513 bytes, up 5.7% from 4,083,177 bytes at the project checkpoint. Processor definitions and type archives are separate. The [recorded executable identity](run/release-decode.json) ties these measurements to that build.

### Database reports and type extraction

All 16 installed GDT archives were used, totaling 21,688,499 compressed bytes. The first task read database metadata and table names and counts for 277 main tables accounting for 1,009,338 records. It did not compare every individual database row. The second checked the name, kind, size and component count of 16,002 structs and 804 unions in record order, including duplicate names.

| Task and samples | Passes per JVM | Exsanguinate | Ghidra Java | Less time | Blood peak RSS | Java peak RSS |
|---|---:|---:|---:|---:|---:|---:|
| [32 database reports](run/release-db-1.json) | 1 | 241.69 ms | 497.89 ms | 51.5% | 72.28 MiB | 79.73 MiB |
| [16,806 type records](run/release-types-1.json) | 1 | 126.17 ms | 532.79 ms | 76.3% | 72.66 MiB | 106.17 MiB |
| [32 database reports](run/release-db-4.json) | 4 | 244.57 ms | 379.14 ms | 35.5% | 72.30 MiB | 90.01 MiB |
| [16,806 type records](run/release-types-4.json) | 4 | 134.22 ms | 418.85 ms | 68.0% | 73.02 MiB | 143.20 MiB |

Each time is the median batch duration divided by the number of passes. Each one-pass comparison used six alternating pairs. Each four-pass comparison used four pairs and reused one JVM across all 64 archive reads per batch. Exsanguinate launched 32 sequential processes per pass for database and table reports, 16 for types. Peak RSS is the median of each batch’s largest individual child process.

These are warm filesystem cache measurements from process launch to exit. They include startup, file I/O and JSON output. The Ghidra adapter uses temporary unpacked databases and emits additional schema metadata for types. Compilation, harness parsing and validation are outside the timer. Reports were checked before, during and after measurement. The difference includes storage and initialization choices. It cannot be attributed solely to language performance.

### Processor loop

[Ten alternating pairs](run/release-decode.json) generated identical full assembly and raw p-code listings before timing. The timed loops compared instruction counts, operation counts and checksums on each pass. The two O3 builds used profile-guided optimization. Loading, desktop startup and decompilation are outside this timer.

| Target | Instructions | P-code ops | Blood | Ghidra C++ | Less time | Blood peak RSS | C++ peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| x86-64 | 69,052 | 466,950 | 29.31 ms | 47.45 ms | 38.2% | 21.81 MiB | 29.75 MiB |
| ARM64 | 59,925 | 309,495 | 39.25 ms | 52.45 ms | 25.2% | 21.83 MiB | 28.42 MiB |

### Twelve processor configurations

The [full listing comparison](run/listings-12.json) checked 3,489,224 lines of assembly and raw p-code byte for byte. It used x86-64, AArch64, ARMv7, RV32, RV64, big- and little-endian MIPS32 and MIPS64, PowerPC32, PowerPC64 and SPARC32. The report records the input and listing SHA-256 digests for each target and both executable identities.

Each input repeats the text section of [three numeric kernels](../harness/bench_fixture.c) to roughly 240 KB. The first two use Apple Clang and Mach-O. The other ten use freestanding LLVM ELF objects. The repeated lines exercise the same code at different addresses. They do not count as distinct test cases. Reproduce with the stock engine described below.

```sh
python3 -I harness/sleigh_bench.py "$S" "$W/gd2/stock-pgo" "$G/Processors" --extended --compare-only --json build/listings-12.json
```

### Saved project workflows across two Exsanguinate builds

[Eight alternating pairs per command](run/release-workflows.json) used synthetic projects with 4,096 functions each. The pair moves all functions, changes 1,024 bodies and includes 3,072 saved names, 2,048 comments and 512 bookmarks. The earlier build is the 3,684,473-byte executable from the earlier matched decode benchmark. The candidate adds persistent review decisions, local scripts and offline history. The five workflows use their shared, default command syntax. Output matched byte for byte, including the six batch artifacts. Small changes can be timing noise.

| Command | Earlier median | Current median |
|---|---:|---:|
| `compare` | 15.36 ms | 15.53 ms |
| `transfer` | 22.10 ms | 21.78 ms |
| `export-graph` | 15.59 ms | 15.60 ms |
| `workbench` | 6.29 ms | 6.48 ms |
| `batch` | 9.19 ms | 9.18 ms |

### What passed and where the port still differs

The [build log](run/native-reviewed.txt) shows zero lint findings and 317 native tests passing. The optimizer reported 2,101 live functions without a profile and zero stale functions. The [68 integrated checks](run/verification-reviewed.txt) include Ghidra headless comparisons and offline Chromium. An independent build from an empty compiler store also passed all 317 tests. Ghidra again logged the unsupported x86 FunctionPurgeAnalysisCmd operation during XML import.

- The [processor check](run/sleigh-reviewed.txt) matched 1,734,473 lines over 148 processor and context pairs, including matching error records. The stripped C checks found 68 of 72 starts, with the same four misses as Ghidra and no extras.
- The [recompiled C comparison](run/roundtrip-reviewed.json) matched 1,072 of 1,072 configurations across 32 libraries. Of 321,600 attempted calls, 321,068 agreed and 532 were skipped when the original signaled or timed out. The driver reported low variation for `mark` and `ptrdiff`.
- The C renderer emitted 55 of 62 eligible programs. Of 530 text checks, 169 passed, 293 differed and 68 were skipped. The C++ reference matched 528. Execution on local examples and conformance to the Ghidra text checks measure different properties.

### Workflow accuracy

A browser review containing one accepted, one rejected and one undecided match transferred only the accepted edit. Both consumers rejected 35 malformed review files and a one-byte change to either input. A second test with 1,500 pairs transferred the 500 accepted names and comments. The [scripted batch](lanes/batch.md#run-a-saved-edit-on-several-programs) committed two projects and rolled back the third before bundling and restoring the collection.

In a [sparse Intel HEX comparison](lanes/hex-export.md#reference-and-synthetic-verification) the two Ghidra loaders reproduced all 54 bytes from Exsanguinate’s exports. Ghidra’s Intel exporter shifted eight bytes across a gap on that fixture. The port preserved their addresses. The [nested C layout comparison](lanes/cparse.md#nested-anonymous-structs-and-unions) checked 13 records for each of ILP32 and LP64 against Clang and Ghidra.

### Reproduce the additional measurements

Build with `--test --lint --pgo` and use the development Mac prerequisites below. Set `EARLIER` to a preserved baseline executable for the five-command comparison. The [baseline code](https://github.com/zaydiscold/exsanguinate/tree/c88c772) predates the project checkpoint.

```sh
S=build/exsanguinate
for task in db types; do
  python3 -B "harness/${task}_bench.py" "$S" --pairs 6 --json "build/$task-1.json"
  python3 -B "harness/${task}_bench.py" "$S" --pairs 4 --passes 4 --json "build/$task-4.json"
done
python3 -B harness/workflow_bench.py "$EARLIER" "$S" --functions 4096 --pairs 8 --json build/workflows.json
```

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

Apple silicon, [Blood dev 0.0.25](https://github.com/anomalyco/blood/commit/2be9cb629007127ce459b0fe6cb4359863f5cc9d) and Ghidra 12.0.3. This checkpoint includes the project manager, bulk editing, fixed C prototype import and indexed copy return fix. It predates the subsequent project history, packing and data interchange changes. The [earlier benchmark samples](run/matched-pgo.json) identify that executable by SHA-256.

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
