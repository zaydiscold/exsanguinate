# Porting Ghidra's decompiler engine

The first native C printer matched 373 of 530 text checks by rewriting the output of a small, separate decompiler. It covers x86-64 and ARM64, and its rules were written against those fixtures. This port replaces it with Ghidra's own design: p-code from the SLEIGH engine, data-flow in SSA form, a fixed pipeline of actions and rules, block structuring and the C printer. The SLEIGH layer already handles 148 processor and context pairs, so the port serves all of them.

## How progress is measured

Ghidra's pipeline (`ActionDatabase::universalAction` in `coreaction.cc`) is a fixed list of actions and rules. The judge is Ghidra's C++ decompiler, built with action tracing by `harness/oracle_build.sh` and driven by `harness/oracle.py`. It prints the whole function after any action, and each rule as it fires with the operation before and after.

A pass counts as ported when the function state after it is identical to the judge's on every fixture that reaches it. Text checks on final C come last. No source file may mention a fixture, a fixture's function name, an address from one, or a constant that only appears in one.

## Where it stands

Checked on 2026-12-28 by running both programs on the same input. Each command also plants a few wrong values and confirms that it finds exactly those.

| Package | Compared with Ghidra's C++ | Different | Check |
|---|---|---:|---|
| `dcore` | Raw state after flow following, 158 of 158 fixture functions | 0 | `harness/dcore_check.py --quiet --stage all` |
| `dcore` | State after SSA construction, 158 of 158 | 0 | same |
| `dcore` | State after dead code removal, 158 of 158 | 0 | same |
| `dcore` | Later rounds of SSA construction and dead code removal: 1,981 fixture steps and 9,600 generated graphs | 0 | `harness/dcore_replay.py --suite later`, then `--suite revisit --no-fixtures` |
| `dcore` | Value ranges that guard memory reads: 8 fixture steps and 18,360 generated graphs | 0 | `harness/dcore_replay.py --suite guards --no-fixtures` |
| `dcore` | Splitting preferred registers, 14,560 graphs in both byte orders. Injected instruction bodies, 7,000 graphs and 8 fixture steps | 0 | `--suite splits`, `splits-be` and `inject`, each with `--no-fixtures` |
| `dproto` | 2,666,770 rows of parameter assignment, register effects and recovery over all 271 processor and compiler selections | 6 to 8 | `harness/dproto_check.py --skip-build --details 0` |
| `dspec` | Processor and compiler description files read in Blood: 41,535 settings over all 271 selections, including the one both refuse, and the inputs of 158 of 158 fixture functions | 0 | `harness/dspec_check.py` |
| `dtypes` | 1,049,773 lines of layout, ordering, casts and declarations | 0 | `harness/dtypes_check.py --self-test` |
| `dblocks` | 23,417 control flow graphs, 162 of them from the fixtures | 0 | `harness/dblocks_check.py --count 20500 --stress --fixtures --large` |
| `drange` | 5,000,000 range and 5,000,000 float cases | 0 | `harness/drange_check.py range --count 5000000`, then `float` |
| `drange` | 100,000 cases of 128-bit arithmetic | 12,504 | `harness/drange_check.py word --count 100000` |
| `drules` | 53 simplification rules, 169,600 generated graphs | 0 | `harness/rule_check.py --build` |
| `drulesb` | 62 more rules, 198,400 generated graphs | 0 | `harness/ruleb_check.py --build` |
| `dflow` | 20 rules and conditional execution: partial registers, split floats, double-width values, string copies. 75,600 graphs | 0 | `harness/dflow_check.py --build` |
| `dinfer` | 20 pointer and type rules, 52,000 graphs | 0 | `harness/dinfer_check.py --build` |
| `dinfer` | Type inference and casts, 26,000 generated snapshots | 0 | same |
| `dact` | 8 control flow actions, 19,200 generated graphs and 1,144 fixture applications | 0 | `harness/dact_check.py --build` |
| `dpool` | **From raw bytes to the end of Ghidra's full loop, joined and in order.** Program structure is the same on 158 of 158 fixture functions. With the type of every value compared as well, 150 of 158 | 8 | `harness/rule_check.py --raw --through fullloop` |
| `dfinal` | **The whole engine: raw bytes in, C out.** 140 of 158 fixture functions print the same C as Ghidra, byte for byte | 18 | `harness/engine_check.py` |
| `dfinal` | From the cleanup pass to printed C, joined and in order, starting from Ghidra's state at that point: 151 of 158 fixture functions byte for byte | 7 | `harness/dfinal_check.py` |
| `dcall` | 27 call, return, stack, switch and setup actions: 134,800 generated cases and 14,787 replays from 158 of 158 fixture functions | 0 | `harness/dcall_check.py` |
| `dmerge` | 15 merging, stack variable and naming actions: 80,000 generated cases and 3,251 replays from 158 of 158 fixture functions | 0 | `harness/dmerge_check.py --fixtures --self-test` |
| `dprint` | C text, byte for byte, starting from Ghidra's own final state: 158 of 158 fixture functions and 5,000 of 5,000 compiled ones on x86-64, arm64, ARM, MIPS and PowerPC | 0 | `harness/dprint_check.py --jobs 2 --max-bytes 2048` |
| `demit` | 100,000 each of expressions, token streams and literals | 0 | `harness/demit_check.py expr --count 100000`, then `tokens`, `literal` |

The joined run is `dpool`. It starts from the program's bytes and takes no state from Ghidra. It follows the code, builds SSA form, removes dead code, runs Ghidra's first pool of 134 rules until nothing changes, then block structuring, the second rule pool and the actions after it. Then it goes around again until nothing changes, as Ghidra does. On the first lap the state is compared after every rule change and every action. On later laps it is compared at six points and at the end of the lap, with the number of times each rule was tried and applied, and both sides must stop on the same lap. Around that loop is a second one, which cleans up empty blocks, labels switch cases, splits returns and turns type recovery on, then goes back for more laps until neither loop changes anything. All 158 functions are the same throughout. Blood reads the processor and compiler definition files itself. The test script unpacks the fixture and passes its bytes and declarations in.

The two halves are joined. `dfinal raw` starts from the program's bytes, runs the loops above, then cleanup, merging, naming, casts and the printer, and starts over when an indirect call or a switch turns out to need it, as Ghidra does. Its C is the same as Ghidra's on 140 of 158. The structure comparison alone could not see a wrong type: adding types to it first showed 48 functions with one, and 8 are left.

The other rows test one pass at a time, on graphs built to make it fire, and most of the graphs do. `RuleSignForm2` changes an operand and still reports that it did nothing, in Ghidra as here, so its check compares the changed operands. `RuleTransformCpool` is only checked with an empty constant pool. No fixture makes `nodejoin` change anything, so only generated graphs test it.

Of the 144 passes that do something in the [trace](run/passes.json), 140 now match Ghidra. They account for 29,804 of the 29,839 traced steps (99.9%). The four without a check of their own are `start`, `prefercomplement`, `structuretransform` and `finalstructure`.

The 12,504 differences are one bug in Ghidra 12.0.3. Its `udiv128` writes one digit past the quotient when a four-digit number is divided by a one-digit number, which damages the numerator. The check computes each of those cases a third way, with the C compiler's own 128-bit division, and that agrees with the port every time. See [the package notes](../source/pkg/drange/API.md).

The 6 to 8 `dproto` rows list the same entries in another order. Ghidra sorts them by memory address, so its own order changes from run to run.

Cost of the whole engine, on the 140 functions whose C is identical: a full run takes 11.4 billion cycles and Ghidra's console 19.9 billion, both built with normal optimization. Nearly all of Ghidra's share is start-up: opening the program and its processor alone takes 19.2 billion. The new engine starts lighter but works harder. On the 109 x86-64 functions, everything beyond its cheapest run adds up to 5.2 billion instructions, and Ghidra's decompiling takes 1.2 billion, so the engine does about four times the work once running. Seven functions cost more than Ghidra in total, `remtest` the most. Measured with `harness/engine_speed.py`, [all figures](run/engine-speed.json).

Cost, on six graphs of 1,024 and 2,048 blocks: `dblocks` runs 964 million instructions and the C++ 1,509 million, 36% fewer, at the same peak memory (7.4 MB). The first version of the port needed 2.4 times as many as the C++, because it compared every open path with every other one.

The C printer is exact when it is given Ghidra's final state. Given the state `dfinal` computes, it is exact on 151 of 158. `exsanguinate decomp` still uses the older small decompiler, and switches over when the whole pipeline matches.

## Packages

All under `source/pkg`. A package may use the ones above it.

| Package | From Ghidra's C++ | Holds |
|---|---|---|
| `sleigh` | sleigh, slgh*, space, opbehavior | Decoding and raw p-code. Done. |
| `drange` | rangeutil, float, multiprecision, `address` bit helpers | Value ranges, float formats, masks. No function state. |
| `dtypes` | type, cast, unionresolve (resolution scoring only) | The data-type factory, layout, ordering, cast rules |
| `dproto` | fspec, modelrules, cspec and pspec reading | Calling conventions and parameter assignment |
| `dblocks` | block, blockaction | Block graph, loops, dominators, structuring |
| `demit` | prettyprint, printlanguage, constant and string forms of printc | Tokens, line breaking, operator precedence |
| `dcore` | varnode, op, funcdata*, flow, heritage, cover, variable, merge | One function: storage, edges, SSA |
| `drules` | action, ruleaction, coreaction, subflow, double, condexe, constseq | The pipeline |
| `dprint` | printc, database, varmap | Symbols, names and final C |

## Conventions

- Pointers become `u32` indices into arenas owned by one struct. `sleigh.NIL` (`0xFFFF_FFFF`) means none. Freed entries are flagged and never reused while a pass runs.
- Names follow the C++ so a reader can compare the two: `Funcdata::opSetInput` is `Funcdata.op_set_input`.
- Iteration order is behavior. Where Ghidra walks a `std::set` or `std::list`, keep the same order.
- Every file opens with the C++ file it comes from. Ghidra is Apache-2.0, see [NOTICE](../NOTICE.md).
- Not supported means a typed error with a reason. Never silently different output.
- Files stay under about 700 lines. No em dashes.

## Working on one package

```sh
python3 -I harness/lane.py PACKAGE check
python3 -I harness/lane.py PACKAGE test
python3 -I harness/lane.py PACKAGE lint
python3 -I harness/oracle.py divopt.xml divoptu raw heritage deadcode
python3 -I harness/oracle.py divopt.xml divoptu trace
```
