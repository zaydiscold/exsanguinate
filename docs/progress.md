# Port progress

**2026-12-27** · Ghidra 12.0.3 reference · 5,128,009 byte executable

[Build and try it](../README.md#build) · [Measurement notes](compatibility.md) · [Roadmap](../PLAN.md) · [Source data](results.json)

The 48 checks below touch **24 of 98** module directories in the [reference inventory](ghidra-inventory.json). A single check may touch multiple modules. Passing a sample tells us which behavior matched. It cannot measure the share of the whole application ported.

[![Native C text comparison](assets/native-c.svg)](run/native-changes.json)

See the [individual changes](run/native-changes.json), [same-input executions](run/roundtrip-core.json) and [full test log](run/verification-core.txt).

## Time on matched inputs

![Four paired timing comparisons](assets/performance.svg)

These are preserved measurements from the previous build. The new executable passed the same listing comparison on all twelve targets. Each pair has its own scale. Archive times include startup and file I/O for a pass through all 16 archives. Decode loops exclude loading. [Samples, peak memory and timing boundaries](compatibility.md#database-reports-and-type-extraction).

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
| Native C text expectations | 373 / 530 | 70.4% | 114 mismatches and 43 skipped. Kept all 169 prior matches and gained 204. The reference matched 528. Developed against these same expectations. |
| Eligible programs emitting native C | 57 / 62 | 91.9% | 5 refused. Another 17 programs are outside the eligible language pairs. |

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
| Language catalog IDs | 181 / 181 | 100.0% | 12.0.3 XML, 58 processor filters and 271 compiler selections. Separately verified 189 IDs in 12.2. |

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
| Comments after page allocation | 147 / 147 | 100.0% | 144 rows, seven indirect values, 4 bookmarks. Also checked shrinking, clearing and restoring the table. |
| Direct imports compared with two-step workbenches | 3 / 3 | 100.0% | JSON, XML and packed GZF. A mixed collection with four failed rows survived a bundle round trip. |
| Report tables | 10 / 10 | 100.0% | Projected fields, inclusive ranges, empty reports and escaped output for saved projects. |

### Types

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Composite type records | 16,806 / 16,806 | 100.0% | 16,002 structs and 804 unions across 16 archives. Names, sizes, kinds and stored component counts. |
| C prototypes on two ABIs | 20 / 20 | 100.0% | Ten signatures on each ABI with Clang and Ghidra. Nine fixed signatures per ABI through XML. Variadic declaration through the C parser. |
| Generated C struct layouts | 1,000 / 1,000 | 100.0% | 3,000 field layouts against Clang on LP64. Restricted C grammar. |
| Type archives exported to C headers | 16 / 16 | 100.0% | Clang compared generated layouts against Ghidra. Unsupported definitions may need opaque storage. |
| Bitfield layouts | 568 / 568 | 100.0% | 284 layouts per x86 ABI with 936 bitfields each, checked against Clang. |
| Type archive edits reopened | 12 / 12 | 100.0% | Ghidra checked 305 composites after each edit. The writer only changes supported inline metadata. |
| Structures applied to the listing | 4 / 4 | 100.0% | Two layouts and four typed instances reopened with unchanged bytes. |

### Build

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Native tests | 351 / 351 | 100.0% | Zero skipped or refused. Targeted lint passed with the pinned development compiler. |

### Integration

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Regression suites | 89 / 89 | 100.0% | Includes headless Ghidra, offline Chromium, LLVM and Clang checks. |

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
| Additional Program Diff sets | 4 / 4 | 100.0% | References, equates, defined data and functions. Verified separately from the byte and markup sets. |

### Data types

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Packed layout checks | 128 / 128 | 100.0% | 64 layouts on each of two x86 targets. Byte sizes and offsets matched. Ghidra XML lost packing settings. |

### Interchange

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Intel HEX and S-record imports | 2 / 2 | 100.0% | Both loaders recovered 54 bytes in three ranges. Ghidra did not expose the Motorola start address. |
| XML register ranges | 31 / 31 | 100.0% | Two functions with modern and legacy records, including edited storage. |

### Offline timeline

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| Saved timeline navigation suite | 1 / 1 | 100.0% | Synthetic snapshots, threads and source locations. This tests one interface workflow. Native traces and live debugging remain open. |
| Packed trace snapshots | 4,107 / 4,107 | 100.0% | Four saved traces, including 517 listed threads in total. Tested event navigation on two small traces. |

### Objects and symbols

| Check | Matched | Rate | Scope |
|---|---:|---:|---|
| COFF objects | 7 / 7 | 100.0% | LLVM comparison of 72 sections, 114 primary symbols and 65,651 relocations. |
| PDB type records | 395 / 395 | 100.0% | 377 x86-64 and 18 ARM64 type records checked against LLVM. Metadata only. |
| Itanium C++ names | 128 / 128 | 100.0% | 64 decoded names per target. Unknown names are kept verbatim. |
| JVM class models | 13 / 13 | 100.0% | Synthetic classes checked against javap and raw Code offsets. |
| Archive formats | 3 / 3 | 100.0% | GNU, BSD and Darwin ar member order, symbols and exported bytes checked against LLVM. |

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
| `Debug/Framework-TraceModeling` | Packed trace snapshots |
| `Debug/ProposedUtils` | — |
| `Debug/TaintAnalysis` | — |
| `Features/BSim` | — |
| `Features/BSimFeatureVisualizer` | — |
| `Features/Base` | Stripped C function starts, Stripped assembly with embedded data, GZF annotations after resizing, Successful programs reopened after batch import, C prototypes on two ABIs, Generated C struct layouts, Type archives exported to C headers, Packed layout checks, Typed property changes, Batch script outcomes, Intel HEX and S-record imports, Bitfield layouts, Structures applied to the listing, Report tables, XML register ranges, COFF objects |
| `Features/BytePatterns` | — |
| `Features/ByteViewer` | — |
| `Features/CodeCompare` | — |
| `Features/DataGraph` | — |
| `Features/DebugUtils` | — |
| `Features/Decompiler` | Native C text expectations, Eligible programs emitting native C, ARM64 arithmetic return values, Unsigned constant arithmetic, Function configurations with agreeing results |
| `Features/DecompilerDependent` | — |
| `Features/FileFormats` | Archive formats |
| `Features/FunctionGraph` | GraphML and DOT reference graphs |
| `Features/FunctionGraphDecompilerExtension` | — |
| `Features/FunctionID` | — |
| `Features/GhidraGo` | — |
| `Features/GhidraServer` | — |
| `Features/GnuDemangler` | Itanium C++ names |
| `Features/GraphFunctionCalls` | — |
| `Features/GraphServices` | GraphML and DOT reference graphs |
| `Features/Jython` | — |
| `Features/MicrosoftCodeAnalyzer` | — |
| `Features/MicrosoftDemangler` | — |
| `Features/MicrosoftDmang` | — |
| `Features/PDB` | PDB type records |
| `Features/ProgramDiff` | Program Diff address sets, Additional Program Diff sets |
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
| `Framework/DB` | Database and table reports, GZF annotations after resizing, Type archive edits reopened, Comments after page allocation |
| `Framework/Docking` | — |
| `Framework/Emulation` | Scalar operations against Ghidra C++ |
| `Framework/FileSystem` | — |
| `Framework/Generic` | — |
| `Framework/Graph` | — |
| `Framework/Gui` | — |
| `Framework/Help` | — |
| `Framework/Project` | Private project and archive inputs, Successful programs reopened after batch import, Offline project browser rows, Revision exports, Batch script outcomes, Direct imports compared with two-step workbenches |
| `Framework/Pty` | — |
| `Framework/SoftwareModeling` | Stock engine listing comparisons, Compiled processor and context pairs, Composite type records, C prototypes on two ABIs, Type archives exported to C headers, Interchange of memory references, Packed layout checks, Language catalog IDs, Bitfield layouts, Type archive edits reopened |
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
| `Processors/JVM` | JVM class models |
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

Executable SHA-256 `dbfaee66f2c78f62881ff2301f2fe561bf1f4812a3550d8ffbe480a3941c1b14`

Blood [development compiler](https://github.com/anomalyco/blood/commit/aeb7ecb59844eafce33d6de8811efe05df57135f)

Regenerate this page and the chart from the repository root with `python3 -I harness/progress.py`.
