# Port progress

**2026-12-27** · Ghidra 12.0.3 reference · 4,315,513 byte executable

[Build and try it](../README.md#build) · [Measurement notes](compatibility.md) · [Roadmap](../PLAN.md) · [Source data](results.json)

The 33 checks below touch **19 of 98** module directories in the [reference inventory](ghidra-inventory.json). A single check may touch multiple modules. Passing a sample tells us which behavior matched. It cannot measure the share of the whole application ported.

## Time on matched inputs

![Four paired timing comparisons](assets/performance.svg)

Each pair has its own scale. Archive times include startup and file I/O for a pass through all 16 archives. Decode loops exclude loading. [Samples, peak memory and timing boundaries](compatibility.md#database-reports-and-type-extraction).

| Workload | Blood | Ghidra | Time saved |
|---|---:|---:|---:|
| 32 database reports · 1 pass | 241.69 ms | 497.89 ms | 51.5% |
| 16,806 type records · 1 pass | 126.17 ms | 532.79 ms | 76.3% |
| 32 database reports · 4 passes | 244.57 ms | 379.14 ms | 35.5% |
| 16,806 type records · 4 passes | 134.22 ms | 418.85 ms | 68.0% |
| x86-64 decode | 29.31 ms | 47.45 ms | 38.2% |
| ARM64 decode | 39.25 ms | 52.45 ms | 25.2% |

## Checks by workflow

The rate belongs to that row’s input set. Some inputs are repeated across configurations. Counts include refusals where stated.

### Decompiler

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Native C text expectations | 169 / 530 | 31.9% | 293 mismatches and 68 skipped checks. The earlier decode benchmark build matched 148. The C++ reference matched 528. |
| Eligible programs emitting native C | 55 / 62 | 88.7% | Seven refused. Another 17 of the 79 source programs are outside the eligible language pairs. |

### Analysis

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Stripped C function starts | 68 / 72 | 94.4% | Six builds from one source. Both tools missed the same four disconnected starts and added zero. The earlier build recovered 50. |
| Stripped assembly with embedded data | 8 / 8 | 100.0% | Two synthetic files. Exsanguinate reported zero extras. Ghidra reported one extra on x86-64. |

### Processors

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Stock engine listing comparisons | 185 / 185 | 100.0% | Short samples across 181 catalog IDs, including 12 deprecated IDs. |
| Compiled processor and context pairs | 148 / 148 | 100.0% | 4,096 seeded bytes per pair, 1,734,473 equal lines against the patched comparison engine. Includes decode and p-code failures. |
| Cross-compiled listing comparisons | 12 / 12 | 100.0% | 3,489,224 identical assembly and raw p-code lines across twelve target configurations. The same three C kernels are repeated in each input. |

### P-code

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Scalar operations against Ghidra C++ | 106,924 / 106,924 | 100.0% | 37 opcodes, including 256 zero divisor cases. |

### Recompiled C

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| ARM64 arithmetic return values | 52,620 / 52,620 | 100.0% | 12 functions on 4,385 input pairs. Ghidra matched the same expected results. |
| Unsigned constant arithmetic | 376,992 / 376,992 | 100.0% | 22 divisors on x86-64 and ARM64. Compares generated code with expected arithmetic. |
| Function configurations with agreeing results | 1,072 / 1,072 | 100.0% | Four local sources at four optimization levels on arm64 and x86-64. See the execution report for skipped invocations and low variation. |

### Projects

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Database and table reports | 34 / 34 | 100.0% | 17 files, 326 main tables and 1,009,400 records counted. Record contents are a separate check. |
| Private project and archive inputs | 4 / 4 | 100.0% | Four folders, three programs and 81 metadata pairs on each Ghidra input. Checks readback only. |
| GZF annotations after resizing | 99 / 99 | 100.0% | 93 comments and six bookmarks verified after reopening both resized and restored copies. Inline records must fit on their existing page. |
| GraphML and DOT reference graphs | 4 / 4 | 100.0% | Four graphs exported in both formats. Same input, 25 vertices and 25 edges across the four graphs. |
| Successful programs reopened after batch import | 2 / 2 | 100.0% | Two small executables checked against Ghidra. The invalid third input was rejected while the valid programs completed. |
| Offline project browser rows | 102 / 102 | 100.0% | Two valid programs and 100 failed inputs. Paging, language search, sorting and navigation in offline Chromium. |
| Interchange of memory references | 1,711 / 1,711 | 100.0% | Memory reference records from a single packed program. External and register references counted separately. |
| Typed property changes | 8 / 8 | 100.0% | Reopened in Ghidra with 18 properties. Updates cover existing entries only. |
| Revision exports | 2 / 2 | 100.0% | Byte-exact restores including C declarations, annotations and stale CSV rejection. Local format only. |
| Batch script outcomes | 3 / 3 | 100.0% | Two successful edits and one expected rollback. All project data and local pages survived a bundle round trip. |

### Types

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Composite type records | 16,806 / 16,806 | 100.0% | 16,002 structs and 804 unions across 16 archives. Names, sizes, kinds and stored component counts. |
| C prototypes on two ABIs | 20 / 20 | 100.0% | Ten signatures on each ABI with Clang and Ghidra. Nine fixed signatures per ABI through XML. Variadic declaration through the C parser. |
| Generated C struct layouts | 1,000 / 1,000 | 100.0% | 3,000 field layouts against Clang on LP64. Restricted C grammar. |
| Type archives exported to C headers | 16 / 16 | 100.0% | Clang compared generated layouts against Ghidra. Unsupported definitions may need opaque storage. |

### Build

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Native tests | 317 / 317 | 100.0% | Zero skipped or refused. Targeted lint passed on the paired development compiler. |

### Integration

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Regression suites | 68 / 68 | 100.0% | Includes Ghidra headless, offline Chromium and comparison checks. Coverage measurements are separate. |

### Source

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| DWARF line rows | 175 / 175 | 100.0% | DWARF 2–5 line rows across ELF and Mach-O fixtures compared with LLVM. Uncompressed DWARF32 only. |

### Version Tracking

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Transfer decisions enforced | 1,500 / 1,500 | 100.0% | 500 accepted pairs transferred, 500 rejected and 500 undecided pairs retained their target data. |

### Project differences

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Program Diff address sets | 4 / 4 | 100.0% | Compared byte and extent changes, comments, symbols and bookmarks with Ghidra. Flat addresses on one synthetic pair. |

### Data types

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Packed layout checks | 128 / 128 | 100.0% | 64 layouts on each of two x86 targets. Byte sizes and offsets matched. Ghidra XML lost packing settings. |

### Interchange

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Intel HEX and S-record imports | 2 / 2 | 100.0% | Both loaders recovered 54 bytes in three ranges. Ghidra did not expose the Motorola start address. |

### Offline timeline

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Saved timeline navigation suite | 1 / 1 | 100.0% | Synthetic snapshots, threads and source locations. This tests one interface workflow. Native traces and live debugging remain open. |

## Module map

The list includes every installed module under Ghidra. A dash means that no check has been assigned to that module yet.

| Reference module | Recorded checks |
|---|---|
| `Configurations/Public_Release` | — |
| `Debug/AnnotationValidator` | — |
| `Debug/Debugger` | Saved timeline navigation suite |
| `Debug/Debugger-agent-dbgeng` | — |
| `Debug/Debugger-agent-drgn` | — |
| `Debug/Debugger-agent-gdb` | — |
| `Debug/Debugger-agent-lldb` | — |
| `Debug/Debugger-api` | — |
| `Debug/Debugger-isf` | — |
| `Debug/Debugger-jpda` | — |
| `Debug/Debugger-rmi-trace` | — |
| `Debug/Framework-TraceModeling` | — |
| `Debug/ProposedUtils` | — |
| `Debug/TaintAnalysis` | — |
| `Features/BSim` | — |
| `Features/BSimFeatureVisualizer` | — |
| `Features/Base` | Stripped C function starts, Stripped assembly with embedded data, GZF annotations after resizing, Successful programs reopened after batch import, C prototypes on two ABIs, Generated C struct layouts, Type archives exported to C headers, Packed layout checks, Typed property changes, Batch script outcomes, Intel HEX and S-record imports |
| `Features/BytePatterns` | — |
| `Features/ByteViewer` | — |
| `Features/CodeCompare` | — |
| `Features/DataGraph` | — |
| `Features/DebugUtils` | — |
| `Features/Decompiler` | Native C text expectations, Eligible programs emitting native C, ARM64 arithmetic return values, Unsigned constant arithmetic, Function configurations with agreeing results |
| `Features/DecompilerDependent` | — |
| `Features/FileFormats` | — |
| `Features/FunctionGraph` | GraphML and DOT reference graphs |
| `Features/FunctionGraphDecompilerExtension` | — |
| `Features/FunctionID` | — |
| `Features/GhidraGo` | — |
| `Features/GhidraServer` | — |
| `Features/GnuDemangler` | — |
| `Features/GraphFunctionCalls` | — |
| `Features/GraphServices` | GraphML and DOT reference graphs |
| `Features/Jython` | — |
| `Features/MicrosoftCodeAnalyzer` | — |
| `Features/MicrosoftDemangler` | — |
| `Features/MicrosoftDmang` | — |
| `Features/PDB` | — |
| `Features/ProgramDiff` | Program Diff address sets |
| `Features/ProgramGraph` | — |
| `Features/PyGhidra` | — |
| `Features/Recognizers` | — |
| `Features/Sarif` | — |
| `Features/SourceCodeLookup` | DWARF line rows |
| `Features/SwiftDemangler` | — |
| `Features/SystemEmulation` | — |
| `Features/VersionTracking` | Transfer decisions enforced |
| `Features/VersionTrackingBSim` | — |
| `Features/WildcardAssembler` | — |
| `Framework/DB` | Database and table reports, GZF annotations after resizing |
| `Framework/Docking` | — |
| `Framework/Emulation` | Scalar operations against Ghidra C++ |
| `Framework/FileSystem` | — |
| `Framework/Generic` | — |
| `Framework/Graph` | — |
| `Framework/Gui` | — |
| `Framework/Help` | — |
| `Framework/Project` | Private project and archive inputs, Successful programs reopened after batch import, Offline project browser rows, Revision exports, Batch script outcomes |
| `Framework/Pty` | — |
| `Framework/SoftwareModeling` | Stock engine listing comparisons, Compiled processor and context pairs, Composite type records, C prototypes on two ABIs, Type archives exported to C headers, Interchange of memory references, Packed layout checks |
| `Framework/Utility` | — |
| `Processors/6502` | — |
| `Processors/68000` | — |
| `Processors/8048` | — |
| `Processors/8051` | — |
| `Processors/8085` | — |
| `Processors/AARCH64` | Stripped C function starts, Stripped assembly with embedded data, Cross-compiled listing comparisons, ARM64 arithmetic return values, Function configurations with agreeing results |
| `Processors/ARM` | Cross-compiled listing comparisons |
| `Processors/Atmel` | — |
| `Processors/BPF` | — |
| `Processors/CP1600` | — |
| `Processors/CR16` | — |
| `Processors/DATA` | — |
| `Processors/Dalvik` | — |
| `Processors/HCS08` | — |
| `Processors/HCS12` | — |
| `Processors/JVM` | — |
| `Processors/Loongarch` | — |
| `Processors/M16C` | — |
| `Processors/M8C` | — |
| `Processors/MC6800` | — |
| `Processors/MCS96` | — |
| `Processors/MIPS` | Cross-compiled listing comparisons |
| `Processors/NDS32` | — |
| `Processors/PA-RISC` | — |
| `Processors/PIC` | — |
| `Processors/PowerPC` | Cross-compiled listing comparisons |
| `Processors/RISCV` | Cross-compiled listing comparisons |
| `Processors/Sparc` | Cross-compiled listing comparisons |
| `Processors/SuperH` | — |
| `Processors/SuperH4` | — |
| `Processors/TI_MSP430` | — |
| `Processors/V850` | — |
| `Processors/Xtensa` | — |
| `Processors/Z80` | — |
| `Processors/eBPF` | — |
| `Processors/tricore` | — |
| `Processors/x86` | Stripped C function starts, Stripped assembly with embedded data, Cross-compiled listing comparisons, Function configurations with agreeing results |

## Build identity

Executable SHA-256 `32c6cc6d383dcacfe9029368fd47cc04ec88193fa001e60f18014323310e768a`

Blood [development compiler](https://github.com/anomalyco/blood/commit/2be9cb629007127ce459b0fe6cb4359863f5cc9d)

Regenerate this page and the chart from the repository root with `python3 -I harness/progress.py`.
