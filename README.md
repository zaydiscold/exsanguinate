# Exsanguinate

**A Ghidra rewrite in [Blood](https://github.com/anomalyco/blood).** Inspect a program, follow its control flow and carry your annotations across builds. The native command writes an offline workbench that opens in your browser.

[![Exsanguinate. A bat spreads its wings over a city of spires beneath a blood moon.](docs/assets/hero.svg)](docs/design.md)

[Build](#build) · [Try the demo](#try-it) · [Progress](docs/progress.md) · [Benchmarks](docs/compatibility.md) · [Roadmap](PLAN.md) · [Blood issues](FINDINGS.md) · [Contribute](CONTRIBUTING.md)

## Where the port stands

Exsanguinate is a partial port. Its command line and analysis engine are written in Blood. The self-contained HTML workbench embeds JavaScript and CSS. Processor definitions and type archives come from Ghidra.

| What we checked | Observed result |
|---|---|
| [Assembly and raw p-code](docs/run/listings-core.json) | **12 / 12 targets** produced byte-identical listings on three repeated C kernels. |
| [Stripped C programs](docs/compatibility.md#core-comparison) | Both tools recovered **68 / 72** known function starts. Neither added a false start. |
| [Recompiled C](docs/run/roundtrip-core.json) | **1,072 / 1,072** function configurations agreed on 321,062 comparable calls. Another 538 calls were skipped. |
| [Decompiler output](docs/progress.md#decompiler) | **57 / 62** eligible programs emitted C. **373 / 530** text expectations matched, up from 169. |
| [Build checks](docs/progress.md#build) | **351** Blood tests and **89** integration checks passed. The executable is **4.89 MiB** on Apple silicon. |
| [Ghidra 12.2](docs/lanes/current-ghidra.md) | All **16** type archives matched. The test program retained **1,711** references. |
| [Saved traces](docs/lanes/trace.md) | **4,107** snapshots and **517** thread entries matched across four synthetic traces. |

[![C text matches on 530 expectations. Earlier build 169, Exsanguinate 373 and Ghidra 528.](docs/assets/native-c.svg)](docs/run/native-changes.json)

The [module map](docs/progress.md#module-map) links 48 measurements to 24 of 98 installed modules. A link marks a tested behavior. Entire modules can have substantial gaps. Text similarity and execution agreement use different inputs and answer different questions.

The C text score has a limit worth knowing. That printer reshapes the output of a small decompiler written for x86-64 and ARM64, and its rules were developed against the same 530 expectations. It says little about other programs. The [test on unseen C libraries](docs/heldout.md) does: Exsanguinate's C compiled and behaved exactly like the original in 827 of 1,496 ordinary cases and Ghidra's in 646, but Exsanguinate refused 1,118 of 3,432 vector cases where Ghidra refused none, and it still guesses more false starts in a file stripped of its hints. On [libraries neither had been tuned on](docs/lanes/discover.md), Exsanguinate finds 11,813 of 12,133 function starts with 255 false ones and Ghidra finds 10,636 with 92. The [engine port](docs/decompiler-port.md) replaces it with Ghidra’s own pipeline. So far its function state matches Ghidra exactly through SSA construction and dead code removal on 158 of 158 test functions. Starting from the raw bytes, with no state taken from Ghidra, its main loop and the full loop around it run to the end with the same result on all 158, through 27,046 rule changes, with type recovery on. Tested one at a time, 140 of the 144 passes that fire match, and they cover 99.9% of the traced steps. The last stretch, from Ghidra’s state at the cleanup pass to printed C, gives the same bytes on 151 of 158. The two ends are not joined yet, and [each finished package](docs/decompiler-port.md#where-it-stands) has its own count. The target is [every pass](docs/run/passes.json) of a 29,839 step trace.

## Performance

The chart shows the **previous measured build**. The new executable reproduced every listing on all twelve targets. Its speed has yet to be measured under comparable load.

[![Median times in milliseconds. Exsanguinate and Ghidra on two archive tasks and two processor loops.](docs/assets/performance.svg)](docs/progress.md#time-on-matched-inputs)

Each pair has its own scale. The archive tasks include process startup and file I/O. The decode loops exclude loading and decompilation. [See the samples, repeated passes and memory measurements](docs/compatibility.md).

## Build

The pinned compiler is [Blood dev 0.0.25](https://github.com/anomalyco/blood/commit/aeb7ecb59844eafce33d6de8811efe05df57135f). The tested host is an Apple silicon Mac with the Xcode command-line tools, Git, Python 3, LLVM, LLD and a working Blood 0.0.24 seed compiler. The development compiler and its standard library are pinned together in [build.py](harness/build.py). The bootstrap command fetches the pinned Blood source and builds a compiler in the user’s home directory. It leaves the system compiler unchanged. No preloaded project cache is required.

```sh
git clone https://github.com/zaydiscold/exsanguinate.git
cd exsanguinate
python3 -I harness/bootstrap.py
python3 -I harness/build.py --test --lint
build/exsanguinate --help
```

To use a separate compiler and matching source checkout, pass `--compiler PATH` and the source directory to [build.py](harness/build.py). Set `EXSANGUINATE_STORE` to an external directory to select a separate cache. The default build writes `build/exsanguinate` and creates the `sanguinate` and `sang` aliases in the same directory. Older setups can still use `SANGUINATE_STORE` to select the cache. Add the absolute path to `build/` to `PATH` to use `exsanguinate` from another directory.

## Try it

![The offline Exsanguinate workbench showing the four basic blocks of the demo GCD function, a call and the function list](docs/assets/workbench.png)

The basic executable reader works without Ghidra. Use a local example from this repository.

```sh
clang -O2 -fno-inline harness/samples/demo.c -o build/sample
build/exsanguinate info build/sample
build/exsanguinate functions build/sample
```

For the full example, install Ghidra 12.0.3 with its processor definitions and type archives at `/Applications/ghidra_12.0.3/Ghidra`. The showcase uses an edit script to name the GCD function, add a comment and set a bookmark. It then exports CSV, creates an offline comparison and verifies that restoring the original revision recovers the exact bytes. The scorecard reads recorded measurements.

```sh
python3 -B harness/showcase.py build/exsanguinate
build/exsanguinate batch process build/collection build/snapshot.json build/edited.json
python3 -B harness/scorecard.py
```

Start at `build/scorecard.html`. Open the project manager to browse both programs, the history to download an exact revision or the comparison to review changes. Use a new collection directory on repeat runs. Select a function, follow a reference, switch between C, assembly and graph views, or search by address. Preview a batch of name, label, comment and bookmark changes, undo it as a group or save the edited project. Renaming a function preserves its original name. Generated C stays unchanged. Programs, filenames and strings may be present in saved JSON and HTML.

<details>
<summary>Compare the demo before and after a rename, comment and bookmark</summary>

![The comparison view showing the accepted match, unchanged bytes and selected annotation edits](docs/assets/compare.png)

</details>

## Workflows

| Task | Command and scope |
|---|---|
| [Open a saved program](docs/lanes/load-projects.md) | `open` reads GZF, PROGRAM XML or JSON directly. `batch load` builds one offline collection from all three. |
| [Reports](docs/lanes/report.md) | `report` filters ten tables by address, selects columns and exports JSON, CSV or printable HTML. |
| [Edit structures](docs/lanes/desk-types.md) | Define a structure, apply it to a range and undo changes in the workbench. |
| [Function signatures](docs/lanes/prototype-edit.md) | Inspect a signature and replace it only when the project still matches the inspected revision. |
| [Ghidra archives](docs/lanes/gdt-edit.md) | `edit-gdt` updates type and member metadata in a new archive. [Packed comment edits](docs/lanes/gzf-edit.md) can add or remove comments and grow the database. |
| [Saved Ghidra traces](docs/lanes/trace.md) | `trace` reads stored threads and snapshots. Open a timeline with `--timeline`. |
| [Windows objects](docs/lanes/coff.md) | `coff` reads sections, symbols and relocations. [PDB](docs/lanes/pdb.md) reads debug metadata and a subset of CodeView types. |
| [Static libraries](docs/lanes/library.md) | `library` lists embedded members and their symbol index or exports one member by ID. |
| [Processor catalog](docs/lanes/languages.md) | `languages` lists the installed definitions. Filter by processor or export language and compiler metadata as JSON. |
| [Java classes](docs/lanes/jvm.md) | `jvm` reads class metadata and method code offsets. |
| [C++ names](docs/lanes/demangle.md) | `demangle` decodes supported Itanium names and preserves unknown input. |
| [Review conflicts](docs/lanes/review-merge.md) | `review merge` reconciles independent decisions. [Difference sets](docs/lanes/diff-sets.md) identify affected addresses. |
| [Project browser](docs/lanes/workbench.md) | `workbench` opens a saved snapshot. Browse memory, types and metadata, follow references, edit and save. |
| [Local history](docs/lanes/history.md) | `history save`, `history list`, `history browse` and `history export` record revisions, open them offline and recover exact bytes. |
| [Program trees](docs/lanes/tree-edit.md) | `tree` lists, renames and moves groups and creates folders in a saved program. |
| [Property editor](docs/lanes/property-edit.md) | `properties` reads and changes supported typed values globally or at an address. |
| [Comment and bookmark tables](docs/lanes/markup-table.md) | `markup-table` exports a CSV and applies changes to the same revision. Stale tables are rejected. |
| [Project archives](docs/lanes/archive.md) | `archive` lists folders, programs and database metadata in supported private .gpr, .rep and .gar projects. |
| [Packed programs](docs/lanes/gzf.md) | `program` and `import-gzf` read selected flat RAM records, scoped symbols, references, annotations and function ranges. |
| [Packed annotation edits](docs/lanes/gzf-write.md) | `export-gzf` writes a new GZF. Inline comments and bookmark descriptions can grow or shrink within their original page. |
| [XML interchange](docs/lanes/xml.md) | `import-xml` and `export-xml` carry program records and support an explicitly supplied byte sidecar. |
| [Headless projects](docs/lanes/batch.md) | `batch import` and `batch process` create numbered projects and offline pages with a per-input report. |
| [Project bundles](docs/lanes/project-bundle.md) | `bundle pack` and `bundle unpack` transport collections of saved projects. The bundle uses Exsanguinate’s format. |
| [Project scripts](docs/lanes/script-project.md) | `script` and `batch script` apply checked JSON edits to one or more saved programs. A failed edit rolls back that program. |
| [Program differences](docs/lanes/program-diff.md) | `diff` reports changed address ranges, symbols and annotations. Supply byte files to compare initialized memory. |
| [Version tracking](docs/lanes/transfer.md) | `compare` and `transfer` match functions and carry supported annotations to a new snapshot. Ambiguous or conflicting edits are skipped. |
| [Visual comparison](docs/lanes/compare-view.md) | `compare --html` shows C, bytes, annotations and calls side by side. Save accepted matches and apply them with `transfer --review`. |
| [Cross-archive layouts](docs/lanes/type-diff.md) | `type-diff` checks a named type across 2 to 16 archives and reports member offsets, sizes and alignment. |
| [Type archives](docs/lanes/cheader.md) | `types`, `typeview` and `export-c` browse GDTs or emit C11 layouts. Some fields use opaque byte storage. |
| [C declarations](docs/lanes/cparse.md) | `parse-c` reads a subset of C declarations including packed structures, nested anonymous members and fixed prototypes into a type browser or project, with explicit LP64 and ILP32 layouts. |
| [Graph interchange](docs/lanes/graphio.md) | `export-graph` emits GraphML or DOT from an existing project. |
| [Source locations](docs/lanes/sourcemap.md) | `sourcemap` maps addresses to DWARF 2–5 line rows in supported ELF64 and thin Mach-O files. |
| [Symbol maps](docs/lanes/symmap.md) | `symmap` imports ASCII, System.map and Apple linker labels and exports ASCII. |
| [Textual memory images](docs/lanes/hexfile.md) | `import-hex` loads Intel HEX and Motorola S-records with an explicit new byte sidecar. [`export-hex`](docs/lanes/hex-export.md) writes either format from the saved project and bytes. |
| [Saved event timeline](docs/lanes/timeline.md) | `timeline` opens an offline view of snapshots, threads and source locations from an event file. |
| [Decompiler](docs/lanes/decomp-rules.md) | `decomp` emits C for supported functions. `pcode-ssa` builds SSA over raw processor operations. |

For example, keep a Ghidra export next to its byte file and write new output paths.

```sh
build/exsanguinate import-xml program.xml program.bytes > initial.json
build/exsanguinate workbench initial.json > program.html
# Save edits in the workbench as edited.json
build/exsanguinate export-xml edited.json program.bytes > edited.xml
```

Exsanguinate v1 project JSON keeps the `bloodwork_project` version field for compatibility. The exporter checks the digest and byte ranges. Omitting the sidecar produces metadata-only XML. A metadata-only file lacks the initialized memory Ghidra needs to reopen the original program.

## Implementation notes

Follow the native C printer through [control flow](docs/lanes/native-flow.md), [composite fields](docs/lanes/native-fields.md) and [enums, floats and strings](docs/lanes/native-enums.md). Related checks cover [C bitfield layout](docs/lanes/bitfields.md), [XML function records](docs/lanes/xml-records.md) and [Ghidra 12.2 interchange](docs/lanes/current-ghidra.md).

## What remains

The native program analysis and C renderer focus on x86-64 and AArch64. The raw processor reader covers more architectures. Matching an instruction or a text expectation establishes only that specific behavior. Function starts inferred from frame patterns or callback pointers retain their evidence. Desktop docking, live debugging, extensions, multi-user projects and the full scripting API remain open. The native C run has 114 mismatches and 43 skipped checks.

The current workbench accepts programs and raw inputs up to 2 MiB and attempts up to 8,192 instructions. Project JSON is limited to 16 MiB. Truncated listings are identified.

## Validation

Use [the reproduction guide](docs/compatibility.md) for Java headless comparisons, the stock Ghidra C++ reference build, offline Chromium checks and profile-guided builds. The benchmark compares the entire assembly and raw p-code output before timing either engine. It excludes full program analysis and decompilation. The generated scorecard and workbench are local build outputs.

See the [Apache 2.0 license](LICENSE) and [upstream notices](NOTICE.md).
