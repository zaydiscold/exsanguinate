# Bloodwork: Ghidra's core, rewritten in Blood

Working name **Bloodwork** (you send a binary for bloodwork and get its chemistry back). Command name `bw`.
Other names on the table: Dragonsblood (Ghidra is named after a three-headed dragon), Lancet.

## Why this exists

Zayd contributes to the Blood programming language (github.com/anomalyco/blood, branch `dev`, pre-alpha, about a
thousand pull requests a day). Upstream merges only core-team pull requests, so outside contributions go in as
**issues with the patch in the body**. The way we find real bugs is not by reading the tracker: we build real,
finished tools in Blood, the kind Zayd actually uses, and write up every place the compiler, runtime, standard
library, packages, tools or docs are wrong, slow, or missing something small. Forty issues have gone up this round
from a game, a bot, an iPhone tuner, an inference engine, a WebAssembly interpreter and more.

Zayd reverse-engineers binaries with Ghidra. His words for this thread: "What about Ghidra in Blood? ... rewriting it
in Blood, so let's try some of its core functionalities and see if we get any edges or benefits." So this thread has
two products:

1. **Bloodwork itself**: a working reverse-engineering tool with Ghidra's core functions, and an honest table of
   where it beats Ghidra (start-up, speed, memory, one small binary) and where it does not.
2. **Findings for Blood**: every break, limit and slow spot you hit on the way, written up so the lead can post it.
   This is the point of the whole exercise. A reverse-engineering tool leans on exactly what other projects have not
   stressed: enormous match tables and constant data (compile time, compiler memory, code size), bit manipulation,
   memory-mapped files of hundreds of megabytes, hash maps and interval trees with millions of entries, deep
   recursion, arenas, string formatting in volume, and parallel analysis over many functions. Push each until
   something gives, and measure when it does.

## What to build, in order (each stage ends with something that runs)

1. **Loaders** on top of `pkg/binfmt` (it already reads ELF64, Mach-O 64, PE and DWARF line tables, and has an x86
   instruction scanner): fat Mach-O, arm64e chained fixups and the dyld export trie, ELF dynamic symbols and
   relocations, PE imports and exports. Output: sections, symbols, imports, entry points as text and JSON.
2. **Disassemblers** for AArch64 and x86-64, table driven, with Ghidra-style operand text. This is where the big
   tables live.
3. **An intermediate language** in the spirit of Ghidra's p-code (a few dozen operations over varnodes), and lifters
   from both instruction sets, so that everything after this stage is written once.
4. **Analysis**: function discovery (symbols, prologues, call targets), control-flow graphs, cross references,
   strings (ASCII, UTF-8, UTF-16), jump-table recovery, stack-frame and calling-convention recovery, symbol
   demangling (C++ Itanium, Swift, Rust v0).
5. **A decompiler**: constant propagation and dead-code removal on the intermediate language, SSA, control-flow
   structuring into if / while / switch, type guesses for integers, pointers and structs, output as readable
   pseudo-C. It does not need to match Ghidra's output; it needs to be right about what the code does.
6. **The tool**: `bw info|symbols|strings|disasm|cfg|xrefs|decomp FILE [ADDRESS or NAME]`, a headless "analyse
   everything and write a project file" mode like Ghidra's analyzeHeadless, and a JSON output that a script can
   consume. A terminal listing view with pkg/tui is a bonus, not a goal.

## Judges (a second implementation decides who is right)

- **Ghidra 12.0.3** is installed: `analyzeHeadless` and `ghidra` are on PATH, export scripts are in
  `~/ghidra_scripts` (DecompileAll.java and others). Use it headless only, with a project folder inside your working
  space. Never open its window.
- `/opt/homebrew/opt/llvm/bin/llvm-objdump`, `/usr/bin/objdump`, `radare2` (`r2`), and capstone through
  `uv run --with capstone`. For x86, Intel XED through uv if it installs.
- **Differential fuzzing is the main instrument.** AArch64 instructions are 32-bit words: decode hundreds of
  millions of random and structured words in Bloodwork and in capstone and llvm-objdump, and reduce every
  disagreement. For x86-64, random and mutated byte strings. For the lifter, execute the intermediate language in a
  small interpreter and compare register and memory effects with real execution of the instruction on this arm64 Mac
  (a tiny harness that runs one instruction under known register state), and with unicorn through uv for x86-64.
  For the decompiler, compile the pseudo-C back with clang and compare behaviour on test inputs with the original
  function.
- When the judges disagree with each other, write a third opinion from the architecture manual before blaming
  anyone. Corrupt a known number of expected results now and then, and check the harness reports exactly that many.

## What to analyse

Only binaries we own or that are open source: the Blood programs in
`/Users/zaydk/Developer/blood-contributions/hunt/made/` (a game, a bot, a web server, a tuner, a compiler), the
Blood compiler itself, small C, C++, Swift and Rust programs you compile with the tools on this Mac for arm64 and
x86-64 (`clang -arch x86_64`), system tools such as `/bin/ls`, and open-source Linux ELF and Windows PE builds
downloaded as data (busybox, a small MinGW build). No proprietary apps, no licence checks, no protections.

## Where things are

- Project home (source, notes, results; a git repository, commit as you go, never push):
  `/Users/zaydk/Developer/blood-contributions/bloodwork/`
- Blood checkout for building and for patches to Blood (dev commit 49c5ff1, clean):
  `SCRATCH/d-bw` where SCRATCH =
  `/private/tmp/claude-501/-Users-zaydk--t3-scratch-2026-12-23-okay-the-only-goal-right-862d918d/9f64fe14-0bee-40ac-a612-db053626529e/scratchpad`.
  Put Bloodwork's packages under `apps/bw` and `pkg/...` inside that checkout while you work (Blood builds from a
  workspace), and mirror the source into the project home at every milestone.
- Compiler: `/Users/zaydk/Developer/blood-contributions/hunt/blood-dev` (a queue wrapper around a build of dev
  49c5ff1; at most three compilers run at once across all agents on this Mac, so a wait is the queue, not a hang).
  When your current folder is inside `SCRATCH/d-bw` it uses the preloaded store `SCRATCH/db-bw` by itself.
  **Never run `blood load`** (seven minutes and 2 GB each time). Working files: `SCRATCH/w-bw`.
- How to learn Blood fast: `blood-dev guide` (lists the guides), `blood-dev map --sig 'name*'`, the `docs/guide`
  folder and `AGENTS.md` at the checkout root, and the packages closest to this work: `pkg/binfmt`, `tools/binsec`,
  `pkg/gguf` (a careful binary reader), and wave 1's WebAssembly interpreter in
  `/Users/zaydk/Developer/blood-contributions/hunt/r4-wasm/app` (a decoder and an execution loop written by an
  earlier builder).
- What earlier builders learned the hard way, read before writing code:
  `/Users/zaydk/Developer/blood-contributions/hunt/BRIEF4.md` (rules and the post format),
  `/Users/zaydk/Developer/blood-contributions/hunt/LESSONS-ALL.md`, and the `LESSONS.md` files in
  `hunt/r4-podA`, `r4-podD`, `r4-podE`, `r4-podF`, `r4-podG`.
- What is already filed, so nothing is written twice:
  `/Users/zaydk/Developer/blood-contributions/hunt/ALREADY-OURS.md`, the title list `hunt/KNOWN-ISSUES.txt`, and a
  live read-only search before every write-up: `gh search issues --repo anomalyco/blood --include-prs "one or two
  words"` (long phrases return nothing and look like "not reported").

## Findings: how to hand them over

For each finding make a folder `/Users/zaydk/Developer/blood-contributions/hunt/r4-bw/NN-short-name/` with
`post.md` (first line `# [area] what breaks in plain words (patch included)`, then the sections Version / Platform /
Minimal reproduction / Command / Expected vs actual / Kind / Cause / Suggested fix / Tested / Patch, exactly as
BRIEF4.md shows), `fix.patch` (applies to clean dev 49c5ff1 with `git apply --check`; its new test fails without the
fix and passes with it; the package's whole test set passes, with counts), and the scripts behind every number.
A slow spot counts when you profiled a real workload (`blood-dev profile ENTRY --lines`), fixed the std or package
function it pins, and timed old against new in alternating runs with a check value printed. A missing feature counts
when it comes with a patch small enough to review. A limit you hit (the compiler runs out of memory on a 60,000-arm
match, a table that takes four minutes to compile) is a finding even without a fix, if the reproduction is small and
the numbers are honest.

**You never post, comment or push anywhere.** When a finding folder is complete, send one message to the lead thread
(thread id `1dd832e2-bb68-4791-bb0c-ae66862d918d`, with the thread-send tool, mode "auto") naming the folder and one
line on what it is. The lead re-checks it against today's upstream and posts it under Zayd's account. A security
hole in Blood (memory safety, a parser that can be made to read out of bounds) is never written as a post: put it in
`hunt/r4-bw/SECURITY.md` and tell the lead it is there.

## Rules of the house

- Zayd is using this Mac and other agents share it. Never send clicks or keystrokes to the screen, never open a
  window or take focus, never touch a simulator or a browser, never quit or kill anything you did not start.
- Disk is tight (about 13 GB free at launch) and memory is the machine's ceiling. No file over 200 MB, delete big
  temporary outputs as you go (Ghidra project folders, fuzz corpora), stop and tell the lead if free disk goes under
  8 GB (`df -k /`). One Blood command at a time.
- Helpers: you may start at most two child agents at a time for bulk work that splits cleanly (an instruction
  family's decode table, a demangler), and they must not run on the Claude accounts, which the other pods need: use
  DeepSeek (provider `deepseek_harness`, DeepSeek-V4-Pro) or your own provider. Give a helper the same rules, a
  narrow task and a test it must pass. Review what comes back before it goes in.
- Writing, in posts and in notes for Zayd: plain English, lead with the point, exact numbers over adjectives, no em
  dashes, never mention AI tools, assistants or models, no local folder paths or private names inside a post.
- Honest results only. A command that ran is not a result that works. If something was not tested, say so.
- Install nothing globally. Python tools come through `uv run --with ...`.

## What to keep current

- `bloodwork/STATUS.md`: what works today, the exact commands that show it, what is next. Update at every milestone,
  so that a restart (usage limits do stop agents here) loses nothing.
- `bloodwork/VERSUS-GHIDRA.md`: the edges and the gaps, each with a number and the command behind it: start-up
  time, time and peak memory to analyse the same binary, size of the tool, instruction-decode agreement rates,
  how many functions each finds, how many decompile.
- A first message to the lead within the first hour with: stage reached, the first numbers, and any finding so far.
  After that, a message per finding and one summary when you stop.

Work in stages, keep each stage running, and stop after about four hours or when the stage list is done, whichever
comes first, with the summary.
