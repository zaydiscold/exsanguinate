# Native control flow

Measured on macOS arm64 on 2026-12-27 using Blood 0.0.25 at 2be9cb62. The comparison uses the same Ghidra 12.0.3 XML programs and the existing text checker on each isolated build. The base is 1ba4486. The second pass includes the native flow changes, the print-local mapping call in decompiler_native.blood and the stack slot query from the composite field pass. Integrated builds with other printers can have different totals.

| Native C | Eligible | Emitted | Refused | Matched | Mismatched | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 62 | 55 | 7 | 169 | 293 | 68 |
| First pass | 62 | 57 | 5 | 198 | 289 | 43 |
| Second pass | 62 | 57 | 5 | 209 | 278 | 43 |
| Switch joins | 62 | 57 | 5 | 226 | 261 | 43 |

Checking each XML file and check index found 29 new matches in the first pass and 11 more in the second pass, with no lost matches. The second pass matches all five checks in loopcomment.xml and six of twelve in inline.xml. The remaining inlining differences include explicit width conversions, an unbound string argument and the form of the recursive call. The third pass added 17 matches without losing any from the second pass. It now matches 10 of 10 in switchloop.xml and 9 of 9 in switchmulti.xml. The two newly emitted programs account for 25 previously skipped checks. Both still have mismatches. Text matching measures the emitted spelling and structure. The execution checks below cover selected cases.

## Implemented behavior

* In switchind, the guard reads a stack slot after a call and the dispatch reloads it. A matching offset, width and direct edge with no intervening write or call let both operations share the guard. A guard on a low register alone cannot justify indexing memory with an unconstrained wider register.
* In switchmulti, a constant first index hides a loop edge. A temporary graph follows the first read-only relative entry. The final graph must independently recover the bounded table with the same first target. Before rendering, the decompiler checks the full table against the final ordered successors.
* A statement-free dispatch guarded by an exact unsigned range may fold into a switch with a default. The renderer keeps live merge assignments distinct and emits one label per line. Duplicate default targets share a body. Independent preceding tests stay in place.
* A loop can use a for header when a tested merge has an initializer and an independent scalar update at the latch. The pass checks crossed edge assignments and declines to move an update already used by the body. Existing while and do-while handling remains available. Promoted stack slots keep their generated identities so the later local variable mapping can resolve them by offset and width.
* Nested branches can form else-if chains or short-circuit conjunctions. Label and instruction-comment positions block unsafe flattening. Labels guide structure without supplying a name. Instruction comments print on a separate line at the start of the corresponding block. The address must be a decoded instruction start, including a NOP. The printer ignores control bytes, backslashes and comment delimiters. It keeps the text separate from parameter names and quoted string substitution.
* Native XML byte chunks can supply additional blocks for direct branches into unnamed, read-only regions before the next named entry. Temporaries are renumbered while addresses stay sparse. A conditional at a chunk boundary must have both a taken edge and bytes for the exact fallthrough address. A gap on that path refuses the trial. Unknown direct destinations outside mapped code can still be external calls.
* An explicit inline option can clone a direct x86-64 call at the current print. A straight-line leaf may repeat. A branching or calling body can appear only once, and recursive calls remain calls. The analysis checks the pushed address, return load and stack adjustment before joining the paths. Unknown stores and writes overlapping the return slot prevent inlining. Calls in other architectures remain on the regular path.
* Explicit printf and puts declarations can bind simple constant strings from read-only data. The call pass checks all uses before changing the format signature. Unsupported conversions, writable data, missing terminators and disabled read-only analysis leave the old call form in place. Unknown external prototypes can still leave extra inferred arguments.

The switch, loop and conditional rules adapt Ghidra 12.0.3 Apache-2.0 source in Ghidra/Features/Decompiler/src/decompile/cpp. The relevant functions are GuardRecord::valueMatch and JumpBasic::foldInOneGuard in jumptable.cc, BlockBasic::noInterveningStatement and BlockWhileDo::findLoopVariable, findInitializer and finalTransform in block.cc, and PrintC::emitBlockIf and emitSwitchCase in printc.cc. The sparse branch and inline passes adapt FlowInfo::newAddress, target, inlineClone, inlineEZClone, testHardInlineRestrictions and inlineSubFunction in [flow.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/flow.cc). The Blood implementation uses ordered SSA operations, graph checks and structured statements.

## Switch joins

The join pass follows [merge.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/merge.cc) Merge::mergeTestRequired and Merge::mergeOp. It keeps a register parameter as the loop variable only when the entry copy has exclusive use of that parameter, the latch feeds the header directly and every arm preserves the proven width. Stack slots stay separate. Each parallel transfer checks for reads of the previous value. For example, a comparison can select the next case using the dividend before the quotient overwrites it. The pass also recognizes a shared arithmetic input to several case arms, retaining unsigned bits and explicit signed uses.

The value rules adapt [ruleaction.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/ruleaction.cc) RulePiece2Sext, RuleSubCommute and RulePropagateCopy. Signed division and remainder need an exact sign extension of the same input. Unsigned forms need a zero high half. An unknown divisor, zero, signed minus one or an independent high half keeps the wider operation. A low-lane XOR can replace a partial write only when the upper bits come unchanged from the same original value. Constant return copies can disappear when there is no intervening statement and the result has the same type.

## Reproduction

Save the baseline build outside the source tree before building the candidate. Use a separate external Blood store per tree. The default harness limits the compiler to two jobs.

```sh
D=/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests
python3 -I harness/build.py --test --lint
python3 -B harness/decompiler_native_check.py build/exsanguinate --fixtures "$D"
python3 -B harness/native_flow_check.py build/exsanguinate --fixtures "$D" --baseline "$BASELINE"
python3 -B harness/dtprint_check.py build/exsanguinate
python3 -B harness/dtprint_proto_check.py build/exsanguinate
python3 -B harness/divopt_check.py build/exsanguinate
```

The first pass executed 319 of 319 Blood tests. The second pass executed 321 of 321 and the third executed 322 of 322. Standard build lint reported zero findings. Division retained 22 of 22 direct quotients and 188,496 agreeing returns per architecture. The local rerun used temporary files for child input and output after a timeout with concurrent pipes. The vectors and assertions were unchanged.

The execution harness uses clang and Rosetta on macOS. It assembles the original trusted XML bytes at their relative offsets and compiles the generated C with signed wrapping and relaxed alias analysis. External calls in the examples are rebound to local test functions. In twohard the remaining comparison call uses a separate C implementation, with both paths writing to the same event recorder. The harness never runs an arbitrary input image. It uses the named compiler examples in this test suite.

* Two generated three-arm loops agreed on 1,000 inputs each. A second read of the original seed after the loop blocked parameter reuse. The generated quotient, remainder, byte XOR and independent high-half cases agreed on another 5,000 inputs, including mixed high bits.
* The four switch examples agreed on 10,000 inputs each. The tests include mixed upper register bits, repeated destinations and external call events. The loop sample excludes a known nonterminating input.
* The elseif, forloop_varused and twohard examples agreed on all output events, including order, format text and integer values, for 1,000 inputs each.
* The inlined add100 and recursive collatz examples agreed on 10,000 inputs each. The recursive test uses positive values from 1 through 10,000. Separate synthetic checks verify per-print enable and disable, refusal of an overwritten return and refusal of callee stack cleanup.
* Two layouts of a split conditional agreed on 1,000 inputs each. AArch64 split-arm output was inspected as text. The harness checks exact comment placement by block, text preservation, named boundaries, gaps and incomplete instructions.
* A generated sum loop and three-way choice agreed on 1,000 inputs each. A separate loop uses its updated counter in a store and stays a while loop.
* The synthetic reload test accepted an unchanged slot and refused an intervening store or call. Another test accepted an explicitly narrowed index and refused one with uncontrolled upper bits. Five unsupported format examples retained their raw call form.
