# Exsanguinate roadmap

Exsanguinate aims to port Ghidra to Blood, identify limits in the language and measure the cost of producing equivalent results. The [installed module inventory](docs/ghidra-inventory.json) covers Ghidra 12.0.3. The [progress report](docs/progress.md) reports separate checks for each workflow. No single percentage describes the entire port.

## Scope of the current measurements

The [scorecard](docs/progress.md) links 48 measurements to 24 of 98 installed modules. Modules differ in size. A match covers a specific behavior, such as opening a packed trace and selecting an event, while live debugging remains open.

The native C printer [retained 169 checks and gained 204](docs/run/native-changes.json). It emits 57 of 62 eligible programs. The next pass must preserve all 373 matches, resolve 114 mismatches and bring the 43 skipped checks back into scope. Five refusals involve unsupported instructions, an indirect return or a fixture outside the current model. Review all 17 programs outside these language pairs separately. Preserve observable behavior when the reference's C spelling depends on the platform's character width.

## The decompiler engine

The current printer was developed against the fixtures that score it, so more text matches there would not mean more of Ghidra ported. Work has moved to a [port of the engine itself](docs/decompiler-port.md). Ghidra's C++ build lists 219 named passes and groups. In its own fixtures 144 of them change a function, in 29,719 traced steps. The fixtures hold 157 functions, one of which produces no trace. A pass counts once the function state after it is identical to the C++ on every fixture that reaches it.

## What the next build has to demonstrate

| Area | Working now | Next acceptance test |
|---|---|---|
| Processor model | Loads compiled languages and displays assembly and p-code with context | Compile source definitions and compare typed operands, register use, flow and references on complete programs |
| Decompiler | Native C on selected x86-64 and AArch64 functions, plus a separate raw p-code SSA path | Account for all 79 upstream fixtures, emit more typed functions, compare output against the compiled original and report refusals |
| Analysis | Function discovery, evidence, symbols and source locations for supported inputs | Recover disconnected starts without converting padding and unreferenced data into functions on a held-out set |
| Project storage | Portable local revisions, offline bundles, batch scripts, archive inspection, direct GZF and XML import, mixed collections, GZF comment allocation and rebalancing | Preserve related indexes and secondary tables when creating or deleting bookmarks |
| Code Browser | Offline navigation, tree edits, labels, structure editing, range application, typed properties and revision-checked CSV editing | Make listing and type updates transactional across multiple programs, including cancel, undo and reload |
| Data types | Edit archive descriptions and field names, compare layouts, import selected C prototypes and packed structs, export headers | Extend layout edits to new types and validate alignment and calling conventions on more ABIs |
| Version Tracking | Reciprocal matches, selective markup transfer and explicit conflict resolution across independent reviews | Preserve the full decision history and reopen sessions across edits |
| Wider application | Local edit scripts, printable reports and stored Ghidra trace timelines | Resolve stored module and source mappings at each selected snapshot and compare historical states |

## How to compare

Keep Ghidra's processor definitions and type libraries external. Adapt the upstream implementations with [attribution](NOTICE.md). For each workflow, supply identical inputs and verify equivalent outputs before comparing time or memory. Include misses, extra results, unsupported inputs and refusals. Recompile emitted C and compare observable results separately from text similarity.

The [measurement guide](docs/compatibility.md) separates the C++ engine comparison from headless integration. The older whole-JVM versus text-listing timing is withdrawn. See [Blood findings](FINDINGS.md) for reduced compiler examples and their upstream status.
