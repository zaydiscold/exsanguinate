# Sanguinate

**Sanguinate, a Ghidra rewrite in Blood.**

> Work in progress, published as is. Licensed under [Apache-2.0](LICENSE). See [NOTICE.md](NOTICE.md) for Ghidra and Blood attribution. The `build/` outputs linked below are generated locally and aren't checked in.

Sanguinate is a partial port of Ghidra to Blood. Its native executable reads Ghidra processor specifications, analyzes programs and generates offline HTML. Blood implements the engine and CLI. The offline pages use embedded JavaScript and CSS. The installed Ghidra data, Java headless tools and C++ reference builds are separate dependencies for the relevant commands and tests.

## Try the local build

On the development Mac, open [the workbench](build/workbench.html) or [the scorecard and module map](build/scorecard.html). Select a function, switch between C, graph and assembly, and choose an instruction for its raw p-code. Rename a function, add a comment and save the project as JSON. Open that file again to resume. The tab retains 256 undo steps. Saving preserves the annotations and original names. Generated C stays unchanged.

The [edited example](build/edited.html) renames the greatest common divisor function in [demo.c](harness/samples/demo.c). The [comparison](build/comparison.json) matches it by identical bytes and reports a changed name and annotations. The [type browser](build/types.html) uses the installed generic C library archive. The [RISC-V example](build/riscv.html) shows a raw range without assuming any functions.

The following commands use the full `sanguinate` name. The local `sang` alias points at the same binary.

```sh
G=/Applications/ghidra_12.0.3/Ghidra
sanguinate functions build/sample
sanguinate open build/sample "$G/Processors" > build/workbench.html
sanguinate snapshot build/sample "$G/Processors" > build/snapshot.json
sanguinate workbench build/edited.json > build/edited.html
sanguinate compare build/snapshot.json build/edited.json
sanguinate raw "$G/Processors" RISCV:LE:64:default build/riscv.bin 0x1000 > build/riscv.html
sanguinate typeview "$G/Features/Base/data/typeinfo/generic/generic_clib_64.gdt" > build/types.html
```

### Ghidra projects

```sh
sanguinate import-xml program.xml program.bytes > initial.json
sanguinate workbench initial.json > program.html
# After saving the edited project from the workbench
sanguinate export-xml edited.json program.bytes > edited.xml
sanguinate import-gzf program.gzf > archive.json
sanguinate workbench archive.json > archive.html
```

Keep the exported XML beside its byte file. The importer opens only an explicitly supplied sidecar. The exporter checks its digest and maps the recorded byte ranges. Omitting the sidecar produces metadata-only XML, which headless Ghidra cannot open as a standalone initialized program. GZF support reads selected flat RAM records, symbols and comments. Edits are saved in the workbench project. Writing a modified Ghidra database is still open work.

### Scope and limits

- `open` and `snapshot` use the current AArch64 and x86-64 analysis engine. The language catalog and `raw` accept many more targets. A language page alone establishes no decompiler support.
- Workbench generation accepts executables or raw ranges up to 2 MiB and processes at most 8,192 instruction attempts. Project JSON has a 16 MiB limit. The page reports truncated listings. Snapshots include file-backed function bytes and can contain strings and annotations from the input.
- Function starts retain their evidence. Frame patterns, branches across function boundaries and initial callback pointers are inferences. Writable pointers can change at runtime. A raw gap alone provides insufficient evidence.
- Compare uses unique names, exact bytes or normalized complete C. Ambiguous pairings remain uncertain. Side effects, type recovery and equivalence across compiler transformations remain outside that claim.
- The native C renderer matched 59 of 530 eligible Ghidra text checks. It emitted output for 51 of 62 eligible fixtures. Seventeen other fixtures are outside the two supported language pairs. The 597 reference-verdict checks exercise the **matcher** on C++ output.

See [measurements and reproduction](docs/compatibility.md), [the remaining work](PLAN.md), [Blood findings](FINDINGS.md) and [source attribution](NOTICE.md).

## Build and verify

This release used an Apple silicon Mac, Blood dev `5e11782fa23cbb42e7aa2c9231b1ef63ef774d2f` built with 0.0.24, Ghidra 12.0.3, Xcode command-line tools, Homebrew LLVM and LLD, Python, Node and Playwright Chromium. Set BLOOD_TREE to a matching source checkout. The build script copies standard packages into a private workspace and overlays project sources. It uses an offline cache and leaves the supplied checkout unchanged.

```sh
python3 -I harness/build.py "$BLOOD_TREE" --compiler blood-dev-head --test --lint --pgo
python3 -B harness/showcase.py build/sanguinate
python3 -B harness/scorecard.py
```

Omit `--pgo` for a regular release build. The scorecard reads the recorded measurement snapshot. Rebuilding the binary does not refresh those measurements. Use the [verification commands](docs/compatibility.md) when collecting new results.
