# Exsanguinate

**Exsanguinate, a Ghidra rewrite in Blood**

Exsanguinate reads Ghidra processor definitions, analyzes programs, opens saved projects and generates an offline workbench. The command-line tool and analysis engine are written in [Blood](https://github.com/anomalyco/blood). The workbench embeds JavaScript and CSS in a self-contained HTML file.

This is a partial port of Ghidra 12.0.3. [What works](#workflows) · [Measured results](docs/compatibility.md) · [Remaining work](PLAN.md) · [Blood findings](FINDINGS.md) · [Apache-2.0](LICENSE) · [Notices](NOTICE.md)

## Build

The pinned compiler is [Blood dev 0.0.25](https://github.com/anomalyco/blood/commit/2be9cb629007127ce459b0fe6cb4359863f5cc9d). The tested host is an Apple silicon Mac with the Xcode command-line tools, Git, Python 3, LLVM, LLD and a working Blood 0.0.24 seed compiler. The development compiler and its standard library are pinned together in [build.py](harness/build.py). The bootstrap command fetches the pinned Blood source and builds a compiler in the user’s home directory. It leaves the system compiler unchanged. No preloaded project cache is required.

```sh
git clone https://github.com/zaydiscold/exsanguinate.git
cd exsanguinate
python3 -I harness/bootstrap.py
python3 -I harness/build.py --test --lint
build/exsanguinate --help
```

To use a separate compiler and matching source checkout, pass `--compiler PATH` and the source directory to [build.py](harness/build.py). Set `EXSANGUINATE_STORE` to an external directory to select a separate cache. The default build writes `build/exsanguinate` and creates the `sanguinate` and `sang` aliases in the same directory. Older setups can still use `SANGUINATE_STORE` to select the cache. Add the absolute path to `build/` to `PATH` to use `exsanguinate` from another directory.

## Try it

The basic executable reader works without Ghidra. Use a local example from this repository.

```sh
clang -O2 -fno-inline harness/samples/demo.c -o build/sample
build/exsanguinate info build/sample
build/exsanguinate functions build/sample
```

For the full example, install Ghidra 12.0.3 with its processor definitions and type archives at `/Applications/ghidra_12.0.3/Ghidra`. The showcase builds the sample workbench and generates an edited JSON snapshot. The scorecard reads recorded measurements.

```sh
python3 -B harness/showcase.py build/exsanguinate
build/exsanguinate batch process build/collection build/snapshot.json build/edited.json
python3 -B harness/scorecard.py
build/exsanguinate compare build/snapshot.json build/edited.json --html > build/compare.html
```

Open `build/collection/index.html` to browse both saved programs, `build/workbench.html` for the original or `build/compare.html` for a side-by-side review. Use a new collection directory on repeat runs. Select a function, follow a reference, switch between C, assembly and graph views, or search by address. Preview a batch of name, label, comment and bookmark changes, undo it as a group or save the edited project. Renaming a function preserves its original name. Generated C stays unchanged. Programs, filenames and strings may be present in saved JSON and HTML.

## Workflows

| Task | Command and scope |
|---|---|
| [Project browser](docs/lanes/workbench.md) | `workbench` opens a saved snapshot. Browse memory, types and metadata, follow references, edit and save. |
| [Local history](docs/lanes/history.md) | `history save`, `history list` and `history export` record revisions with comments and recover exact snapshot bytes. |
| [Program trees](docs/lanes/tree-edit.md) | `tree` lists, renames and moves groups and creates folders in a saved program. |
| [Property editor](docs/lanes/property-edit.md) | `properties` reads and changes supported typed values globally or at an address. |
| [Comment and bookmark tables](docs/lanes/markup-table.md) | `markup-table` exports a CSV and applies changes to the same revision. Stale tables are rejected. |
| [Project archives](docs/lanes/archive.md) | `archive` lists folders, programs and database metadata in supported private .gpr, .rep and .gar projects. |
| [Packed programs](docs/lanes/gzf.md) | `program` and `import-gzf` read selected flat RAM records, scoped symbols, references, annotations and function ranges. |
| [Packed annotation edits](docs/lanes/gzf-write.md) | `export-gzf` writes a new GZF. Inline comments and bookmark descriptions can grow or shrink within their original page. |
| [XML interchange](docs/lanes/xml.md) | `import-xml` and `export-xml` carry program records and support an explicitly supplied byte sidecar. |
| [Headless projects](docs/lanes/batch.md) | `batch import` and `batch process` create numbered projects and offline pages with a per-input report. |
| [Version tracking](docs/lanes/transfer.md) | `compare` and `transfer` match functions and carry supported annotations to a new snapshot. Ambiguous or conflicting edits are skipped. |
| [Visual comparison](docs/lanes/compare-view.md) | `compare --html` displays C, bytes, annotations and calls side by side in an offline viewer. |
| [Cross-archive layouts](docs/lanes/type-diff.md) | `type-diff` checks a named type across 2 to 16 archives and reports member offsets, sizes and alignment. |
| [Type archives](docs/lanes/cheader.md) | `types`, `typeview` and `export-c` browse GDTs or emit C11 layouts. Some fields use opaque byte storage. |
| [C declarations](docs/lanes/cparse.md) | `parse-c` reads a subset of C declarations including packed structures and fixed prototypes into a type browser or project, with explicit LP64 and ILP32 layouts. |
| [Graph interchange](docs/lanes/graphio.md) | `export-graph` emits GraphML or DOT from an existing project. |
| [Source locations](docs/lanes/sourcemap.md) | `sourcemap` maps addresses to DWARF 2–5 line rows in supported ELF64 and thin Mach-O files. |
| [Symbol maps](docs/lanes/symmap.md) | `symmap` imports ASCII, System.map and Apple linker labels and exports ASCII. |
| [Textual memory images](docs/lanes/hexfile.md) | `import-hex` loads Intel HEX and Motorola S-records with an explicit new byte sidecar. [`export-hex`](docs/lanes/hex-export.md) writes either format from the saved project and bytes. |
| [Decompiler](docs/lanes/decomp-rules.md) | `decomp` emits C for supported functions. `pcode-ssa` builds SSA over raw processor operations. |

For example, keep a Ghidra export next to its byte file and write new output paths.

```sh
build/exsanguinate import-xml program.xml program.bytes > initial.json
build/exsanguinate workbench initial.json > program.html
# Save edits in the workbench as edited.json
build/exsanguinate export-xml edited.json program.bytes > edited.xml
```

Exsanguinate v1 project JSON keeps the `bloodwork_project` version field for compatibility. The exporter checks the digest and byte ranges. Omitting the sidecar produces metadata-only XML. A metadata-only file lacks the initialized memory Ghidra needs to reopen the original program.

## What remains

The native program analysis and C renderer focus on x86-64 and AArch64. The raw processor reader covers more architectures. Matching an instruction or a text expectation establishes only that specific behavior. Function starts inferred from frame patterns or callback pointers retain their evidence. The desktop tools, debugger, scripting, database writes and typed decompiler have substantial gaps.

The current workbench accepts programs and raw inputs up to 2 MiB and attempts up to 8,192 instructions. Project JSON is limited to 16 MiB. Truncated listings are identified.

## Validation

Use [the reproduction guide](docs/compatibility.md) for Java headless comparisons, the stock Ghidra C++ reference build, offline Chromium checks and profile-guided builds. The benchmark compares the entire assembly and raw p-code output before timing either engine. It excludes full program analysis and decompilation. The generated scorecard and workbench are local build outputs.
