# Sanguinate: all of Ghidra, in Blood

Written 2026-12-25. Replaces the order of work in `BRIEF.md`. Sizes were read from the Ghidra 12.0.3 install on this Mac.

## The goal, in Zayd's words

1. Remake all of Ghidra, better.
2. Find what is missing or breaks in Blood when a program this size is written in it.

Both feed one thing: work worth showing to Anomaly, who make Blood.

## What changes

Until now the tool was written from scratch: hand-made decoders for two processors and our own decompiler. From now on we port Ghidra's code and read Ghidra's data files. Ghidra is Apache 2.0, so that is allowed if we keep its notices and say what we changed. The `GPL` folder (GNU demangler, DMG reader) is not copied.

## What Ghidra is made of

| Part | Size | What we do |
|---|---:|---|
| Processor files (`.sla`, compiled) | 133 files for 38 processor folders, 11.7 MB | Read as they are |
| Processor sources (`.slaspec`, `.sinc`) | 275,750 lines | Not rewritten. Read later by our own port of the compiler |
| Decompiler and SLEIGH engine, C++ | 182,323 lines, 132,189 without comments and blanks | Port to Blood |
| of that, the engine that reads `.sla` | about 19,650 lines | Port first |
| Java, everything else | 2,499,099 lines in 12,907 files | Port by feature, see below |
| Type libraries, function fingerprints, start patterns | `.gdt`, `.fidbf`, `.xml` | Read as they are |

The largest Java parts: Base 726,585; SoftwareModeling 405,627; windows (Docking) 156,727; debugger parts over 250,000 together; PDB 91,609; FileFormats 79,144; Emulation 71,633; VersionTracking 55,095; BSim 45,798.

## Judges

- Ghidra's own C++ engine, built here from its source for arm64 with `-O2`. It passes 595 of its 597 decompiler checks (two float-printing checks fail, and one more test file cannot start because the toy processor is not in the install) and 177 of 199 unit tests. This is the baseline: we have to pass every check it passes.
- Ghidra headless, for whole programs.
- LLVM, the processor itself and Unicorn, as before. They catch mistakes that Ghidra makes too.
- Recompile the C and run it against the original, as before.

## Speed: like for like only

The earlier "0.06 s against 39.2 s" compared a plain text listing with Java building full objects. It is withdrawn as a claim. New rule: a speed number counts only when both sides produce the same data and that data has been compared.

- Per instruction that means: length, mnemonic, operands as objects, registers read and written, flow, references, and the p-code.
- Two opponents, both reported: Ghidra headless, and Ghidra's C++ engine at `-O2`. The second one is the hard one. It has no Java to blame.

## Stripped programs

Recovering every function exactly is not possible in general, because the information is gone. So two numbers are reported, always together: functions missed, and functions wrong. Each result carries how it is known:

- **certain**: reached by a call, an entry point, an unwind table or a pointer the loader proves;
- **likely**: matches a known start pattern or fingerprint;
- **guess**: only the bytes look like code.

A guess is never shown as certain. Targets: no wrong function marked certain, and fewer missed and fewer wrong than Ghidra on every test file. Today: 20 missed and 27 wrong of 3,194 on x86-64, against Ghidra's 2,213 and 54. Not yet measured: GCC, MSVC, Go, Rust, hand-written assembly, and data between functions, which is where our method should do worst.

## Stages

Each stage ends with a comparison against a judge, and with a list of what Blood made hard.

1. **Every processor.** Port the `.sla` reader and SLEIGH engine. Pass: the same length, text and p-code as Ghidra's C++ engine on random and real bytes for all 133 files, and a like-for-like speed number.
2. **The decompiler, for real.** Port the C++ decompiler: SSA, about 11,000 lines of simplification rules, types and structs, calling conventions, jump tables, structuring, C printing. Pass: every check the C++ build passes, then identical C on whole programs.
3. **The program database and the analysers.** Memory, symbols, types, references, functions, undo, saved projects. Then the analysers (141 classes carry the name), starting with function starts, no-return, constants, stack, switch tables, strings, DWARF, PDB, unwind tables, C++ classes, Go, Rust, Swift, Objective-C. Pass: a comparison with Ghidra headless per analyser.
4. **Every file format.** 39 loader classes: ELF, Mach-O, PE, COFF, dyld cache, DEX, Intel HEX, raw and the rest. 32-bit files, which we refuse today.
5. **Use what Ghidra knows.** Type libraries, function fingerprints, start patterns, format strings, all demanglers.
6. **The tools around it.** Assembler and patching, emulator, scripting, program comparison, version tracking, similarity search, SARIF and other exports, shared projects.
7. **The windows.** Listing, decompiler, graphs, types, search, side by side. Not a copy of Ghidra's look: every action reachable by keyboard and instant on large files.
8. **The debugger.** Live and recorded traces, on LLDB and GDB.

Stages 1 and 2 come first because every other part stands on them.

## What is kept from the first version

Loaders and their checks, the C++ and Rust demanglers, the function finder for stripped files, the recompile-and-run check, and all comparison scripts. The hand-made ARM and Intel decoders stay as a second opinion on the ported engine, since they already agree with LLVM. Our own intermediate language and decompiler are retired once stage 2 passes.

## What makes it better than Ghidra

To be proven, not assumed: like-for-like speed, memory, one file to install and no Java, results labelled by how certain they are, the same answer on every run, no crash on hostile files, and every disagreement with LLVM or real hardware fixed instead of inherited.

## Findings for Blood

`FINDINGS.md` keeps one line for every place where Ghidra's code had no good equivalent in Blood, compiled badly, ran slower than the C++, or gave a poor error. Each is reduced, checked against the tracker and handed over as before.

## Risks

- **Size.** Stages 1 and 2 are 132,000 lines of real code. The Java is about twenty times the C++ with comments, though much of it is windows.
- **Shape.** The decompiler is built on C++ classes, virtual functions and pointers between shared objects. Blood has values, not shared pointers, so the graph becomes indices into tables. This is the most likely place for a rewrite inside the port, and the most likely source of findings.
- **Speed against C++.** The C++ engine is already fast: all its tests run in about half a second. Beating it is not a given.
- **Build queue.** One Blood command at a time on this Mac limits how fast a large port can be tested.

## Integration checkpoint, 2026-12-26

The new entry point is [Sanguinate](README.md). The installed distribution inventory is in [docs/ghidra-inventory.json](docs/ghidra-inventory.json). Use [the suite results](docs/results.json) for current counts. Older point estimates describe particular tasks. None measures the whole application.

| Area | Current usable scope | Next acceptance milestone |
|---|---|---|
| Processor model | Load compiled languages, browse raw assembly and p-code with context | Source compiler, full typed operands, flow and reference objects |
| Native analysis | x86-64 and AArch64 function recovery, control flow and C | General p-code to typed SSA, higher-level control flow, signed arithmetic and call models |
| Project model | JSON snapshots, XML metadata and byte sidecars, selected packed archive records | Durable program database updates and multi-program projects |
| Code Browser | Offline navigation, note editing, renames, history, save and reopen | Editable listings and types, linked multi-pane tools and program transactions |
| Version Tracking | Unique names, byte ranges and normalized C with change reports | Native correlator sessions and reviewable markup transfer |
| Other modules | Inventory only for most of these | Extension APIs, script host, source debugging, trace model, symbol formats, collaboration |

Run all existing paths on real inputs before broadening a claim. Keep compiler issues separate from application regressions. Do not treat the number of exercised architectures as the number of complete processor implementations.
