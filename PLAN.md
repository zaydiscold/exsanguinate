# Exsanguinate roadmap

Exsanguinate aims to port Ghidra to Blood, identify limits in the language and measure the cost of producing equivalent results. The [installed module inventory](docs/ghidra-inventory.json) covers Ghidra 12.0.3. The [scorecard](docs/results.json) reports separate checks for each workflow. No single percentage describes the entire port.

## What the next build has to demonstrate

| Area | Working now | Next acceptance test |
|---|---|---|
| Processor model | Loads compiled languages and displays assembly and p-code with context | Compile source definitions and compare typed operands, register use, flow and references on complete programs |
| Decompiler | Native C on selected x86-64 and AArch64 functions, plus a separate raw p-code SSA path | Account for all 79 upstream fixtures, emit more typed functions, compare output against the compiled original and report refusals |
| Analysis | Function discovery, evidence, symbols and source locations for supported inputs | Recover disconnected starts without converting padding and unreferenced data into functions on a held-out set |
| Project storage | Batch projects, archive inspection, XML with byte sidecars and limited edits to a copy of a GZF | Reopen a changed database in Ghidra, including length-changing edits, and verify other records remain intact |
| Code Browser | Offline project tree, navigation, comments, labels, bookmarks and saved edits | Make listing and type updates transactional across multiple programs, including cancel, undo and reload |
| Data types | Read type archives, import selected C declarations and export headers | Compare fields, prototypes, calling conventions and bitfields against Clang and Ghidra on multiple ABIs |
| Version Tracking | Reciprocal matches, change reports and conservative markup transfer | Persist reviewed matches and conflicts, then verify repeated application does not overwrite user decisions |
| Wider application | Most extension, scripting, shared project, debugger and trace modules are still unported | Open a multi-program project, run a local script against its project API and replay a saved trace with source navigation |

## How to compare

Keep Ghidra's processor definitions and type libraries external. Adapt the upstream implementations with [attribution](NOTICE.md). For each workflow, supply identical inputs and verify equivalent outputs before comparing time or memory. Include misses, extra results, unsupported inputs and refusals. Recompile emitted C and compare observable results separately from text similarity.

The [measurement guide](docs/compatibility.md) separates the C++ engine comparison from headless integration. The older whole-JVM versus text-listing timing is withdrawn. See [Blood findings](FINDINGS.md) for reduced compiler examples and their upstream status.
