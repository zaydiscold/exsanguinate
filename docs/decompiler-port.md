# Porting Ghidra's decompiler engine

The first native C printer matched 373 of 530 text checks by rewriting the output of a small, separate decompiler. It covers x86-64 and ARM64, and its rules were written against those fixtures. This port replaces it with Ghidra's own design: p-code from the SLEIGH engine, data-flow in SSA form, a fixed pipeline of actions and rules, block structuring and the C printer. The SLEIGH layer already handles 148 processor and context pairs, so the port serves all of them.

## How progress is measured

Ghidra's pipeline (`ActionDatabase::universalAction` in `coreaction.cc`) is a fixed list of actions and rules. The judge is Ghidra's C++ decompiler, built with action tracing by `harness/oracle_build.sh` and driven by `harness/oracle.py`. It prints the whole function after any action, and each rule as it fires with the operation before and after.

A pass counts as ported when the function state after it is identical to the judge's on every fixture that reaches it. Text checks on final C come last. No source file may mention a fixture, a fixture's function name, an address from one, or a constant that only appears in one.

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
