# Sanguinate measurements

Local Apple silicon run on 2026-12-26. The compiler was built from [Blood dev](https://github.com/anomalyco/blood/commit/5e11782fa23cbb42e7aa2c9231b1ef63ef774d2f). The comparator used [Ghidra 12.0.3](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build). No paid data was used. The tested arm64 executable is 3,037,383 bytes. Its SHA-256 is recorded in [the stripped results](run/stripped.jsonl). Ghidra data files are external. A size ratio against the full distribution would compare different products.

## Equal work in the SLEIGH loop

Each run compiles [a separate C input](../harness/bench_fixture.c) to each target and repeats its text to roughly 240 kB. The harness first requires byte-for-byte identical full listings, lengths, assembly and raw p-code. Each timed iteration also checks instruction counts, operation counts and a rolling checksum. The figures are medians of ten alternating pairs. Both engines were trained on [a different scalar source](../harness/samples/scalar.c). Blood also exercised its program and workbench paths. The Ghidra engine used the original C++ sources and the same output adapter for both builds.

| Target | Instructions | P-code operations | Blood O3 PGO | C++ O3 PGO | Reduction |
|---|---:|---:|---:|---:|---:|
| x86-64 | 69,052 | 466,950 | 28.934 ms | 47.300 ms | 38.8% |
| ARM64 | 59,925 | 309,495 | 38.626 ms | 51.400 ms | 24.9% |

[Raw paired measurements](run/stock-pgo.timings) and [separate C++ O2 baseline](run/stock-judge.timings). Excludes JVM startup, loading, typed operand objects, register-use analysis, flow, references, decompilation and interactive work. The measurements support a claim about these two repeated inputs only. The timings cannot establish overall speed or memory superiority. The [compiler log](run/native.txt) includes an incomplete profile coverage warning. One stale function had a reported discarded-count bound of zero.

## Quality checks

- [Integration log](run/integration.txt) includes 37 passing suites and the detailed native C mismatches. Recompiling controlled functions gives 52,620 matching scalar results for each tool and 376,992 matching unsigned arithmetic results for Sanguinate. Text checks are a separate test of emitted source.
- [Initial](stripped-baseline.jsonl) and [final](run/stripped.jsonl) stripped C measurements use the same source and six compiler configurations. Recovery rose from 50 to 68 of 72 starts. Both Ghidra and the final port missed the same four disconnected optimized functions, with zero extras. This source guided the changes. It is a regression fixture, not an independent estimate of accuracy.
- [Seeded comparison](run/sleigh.txt) covers 148 language and context combinations. The C++ driver uses [documented local changes](../harness/judge_patch.py) for these bytes. Matching failure statuses count as agreement. The stock catalog check separately produced 185 exact short comparisons.
- The XML loader test supplies an actual byte sidecar and compares Ghidra imports of the original and regenerated documents. Both contain the same 32 initialized bytes and two disjoint ranges. Both import the qualified name `outer::actual_name` as `actual_name` in Global. The exported XML retains the original spelling. No broader namespace fidelity is claimed.
- The [inventory](ghidra-inventory.json) counts 98 installed modules. A file count, a test pass rate and a share of the whole product answer different questions.

## Reproduce on the development Mac

Start from the root after the [release build](../README.md). Ensure analyzeHeadless, clang, ld.lld and Node are available. The test runner uses a local Chromium installation. The example assumes a fresh directory without whitespace in its path.

```sh
G=/Applications/ghidra_12.0.3/Ghidra
W=$(mktemp -d)
S="$PWD/build/sanguinate"
python3 -B harness/ghidra_inventory.py --check
zsh harness/ghidra_engine.sh "$W/gd2"
zsh harness/stock_judge.sh "$W/gd2"
python3 -B harness/languages.py > "$W/newlangs.tsv"
python3 -B harness/train.py --inputs "$W/train"
zsh harness/stock_pgo.sh "$W"
python3 -B harness/sleigh_bench.py "$S" "$W/gd2/stock-pgo" "$G/Processors"
python3 -B harness/sleigh_bench.py "$S" "$W/gd2/stock-judge" "$G/Processors"
zsh harness/build_judge.sh "$W/jp"
python3 -B harness/sla_compare.py "$S" "$W/jp/slajudge" "$W/newlangs.tsv" 4096 26
python3 -B harness/verify.py "$S" --gd "$W/gd2" --headless
```

The saved run additionally used `--extra-gzf` with a synthetic packed program and `GZF_FIXTURE` for editor testing. Without those optional inputs the database check uses the 16 installed type archives and the browser skips the extra archive interaction. Native GZF checks still create a fresh Ghidra program.

## What the comparison projects actually demonstrate

The [original post](https://x.com/i2cjak/status/2136608231178821972) points to a useful way to demonstrate a port. [KiCad Blood](https://github.com/BackplaneWorks/kicad-blood/blob/6f6ee3b4562f21e2ffcaa7175d22b6e5a9e38fd0/README.md#L3-L30) separates Blood board and schematic functionality from a Rust interface and an optional bridge. Its [parity matrix](https://github.com/BackplaneWorks/kicad-blood/blob/6f6ee3b4562f21e2ffcaa7175d22b6e5a9e38fd0/PARITY_MATRIX.md#L167-L184) scopes the headline speed measurement to version reporting. For Sanguinate the demonstration runs a real decode and p-code workload. [rz-ghidra](https://github.com/rizinorg/rz-ghidra) and [r2ghidra](https://github.com/radareorg/r2ghidra) show how to reuse Ghidra's native C++ without JVM startup. Those implementations informed the choice of an independent native comparator. The Sanguinate executable implements its own engine in Blood.
