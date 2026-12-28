# Native composite fields and array pointers

The native datatest printer reads the command declarations visible at each print and uses the C header parser for sizes, alignment and field offsets. A pointer argument occupies a single general-purpose register. A small by-value record also needs evidence for an integer-class argument on x86-64. Named stack merges require a matching promoted SSA slot, entry-relative displacement and width. A call can supply a pointer-to-array type, with an exact row stride required for arithmetic.

The field walk follows the actual generated load or store. It preserves competing pointer members until the following dereference supplies its offset, width and numeric class. A tie or an unsupported raw use of a converted argument cancels the rewrite. Raw frame accesses must be disjoint from independent typed locals. If a mapped address escapes to an opaque call, a C union gives the typed fields and raw frame a shared allocation with explicit padding. Volatile layouts and unsupported declarations stay on the existing path. Output uses the script's type names and requires those declarations when recompiled.

For x86-64 System V calls, the printer accepts eight-byte integer-class records that travel in one general-purpose register. It follows the bits in shifts, masks, extensions and OR expressions to recover complete fields. A split store requires whole fields with no uncovered padding. A copy that might overlap reads all source fields before writing the first destination. An indexed address can stand in for multiple array members only when the base and index remain unchanged.

The implementation in `source/apps/sang/dtprint_field*.blood` and `dtprint_composite.blood` adapts the traversal and rendering rules of Ghidra 12.0.3 [type.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/type.cc), [unionresolve.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/unionresolve.cc) and [printc.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc) under [Apache 2.0](../../LICENSE-GHIDRA.txt). The record assembly and split stores follow `RulePieceStructure` in [ruleaction.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/ruleaction.cc) and `RuleSplitStore` in [subflow.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/subflow.cc). It works on the bounded grammar emitted by the Blood native printer. It does not implement Ghidra's full propagation or union scoring engine.

## Measurements

Measured on macOS arm64, December 27, 2026, with Blood 0.0.25 and the installed Ghidra 12.0.3 datatests. These are isolated results starting from the 169-match baseline. Other integrated changes can affect the totals.

| Native C | Programs emitted / eligible | Matches | Mismatches | Skipped |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 55 / 62 | 169 | 293 | 68 |
| Field and row rendering | 55 / 62 | 209 | 253 | 68 |

Comparison by XML filename and check index found 40 gains and no losses. The pointer-to-array file matched 10 of 10 checks. The union file matched 30 of 33. Check 6 expects an unsuffixed constant where the native computation uses single precision before converting to an integer. Checks 8 and 10 expect a different spelling for one of two identical byte loads. Both remain byte accesses to the declared character field.

Lint returned no findings and 322 Blood tests passed. The separate Clang harness recompiled the output for two small input programs, one per architecture, and compared 20,000 whole records including padding. It also exercised nine recompiled union functions and one pointer-to-array function over 10,000 input values with independently written expectations. It checks visibility, alternate names, ambiguity, padding, duplicate declarations and a moved stack mapping. These are host C checks against expected behavior. No claim of full binary equivalence follows from the text or host checks.

## Record calls and split stores

A second comparison used the same Ghidra 12.0.3 corpus and Blood 0.0.25 on December 27, 2026. All three builds included the same control-flow, floating-point and enum changes. They preserved original names for promoted stack slots in loops so the field pass could identify them. This comparison uses a different baseline from the first measurement above.

| Native C | Programs emitted / eligible | Matches | Mismatches | Skipped |
| --- | ---: | ---: | ---: | ---: |
| First field pass with the other changes | 57 / 62 | 261 | 226 | 43 |
| Record handling without the call-prototype hook | 57 / 62 | 299 | 188 | 43 |
| Record handling with the hook | 57 / 62 | 307 | 180 | 43 |

Comparing each XML filename and check index found 46 additions and no losses. The additions were 14 in `partialsplit`, 11 in `concat`, 6 in `piecestruct`, 5 in `dupptr`, 4 in `packstructaccess`, 3 in `union_datatype`, 2 in `impliedfield` and 1 in `switchhide`. The call to `dt_composite_transport` after `dt_call_protos` accounts for four checks each in `concat` and `packstructaccess`.

The second build with the hook passed all 335 Blood tests and had zero lint findings. The Clang harness additionally executed 13 recompiled functions over 10,000 input sets, including record calls and returns, field replacement, copies, constants and indexed writes. It checked four stack offsets in three more functions at compile time. Those functions retain opaque call targets and were never executed. Synthetic tests cover declaration order, duplicate declarations, floating-point records and records that require multiple registers. Split-register aggregates and some partial loads still use the existing rendering path.

## Relative pointers and mapped arrays

The relative pointer rules follow Ghidra 12.0.3 [IfcPointerSetting](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/ifacedecomp.cc#L3045-L3080), [TypePointerRel::evaluateThruParent](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/type.cc#L2583-L2596) and [PrintC::opPtrsub](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc#L925-L956). A named offset has to land at the beginning of a declared scalar or structure member. A load inside a nested structure uses the interior pointer directly. An access to a sibling or to the enclosing structure uses Ghidra's `ADJ` notation. Compiling that notation requires the named pointer typedef and an adjustment macro for the enclosing type. The harness defines it using `offsetof`.

The printer resolves script renames and pointer retypes against the byte displacement and width of promoted stack merges. A relative pointer initialized from a different member, a missing merge, an invalid layout or an unsupported use prevents the rewrite. Walking to the next record keeps the native byte stride. The mapped array path uses the validated ranges from the earlier address pass. A stack label comes from a merge or one of its incoming loads. Complete signed four-byte array elements with compatible uses can shed their unsigned storage cast. The load stays in place before the store, including when source and destination are the same element.

The private comparison on December 27, 2026 used the preceding 307-match build as its control. Blood 0.0.25 passed 337 tests and lint reported zero findings. Both builds emitted C for 57 of 62 eligible Ghidra 12.0.3 programs. The updated build matched 320 of 530 checks with 167 mismatches and 43 skipped. The 13 additional matches were five in `pointerrel`, four in `pointersub` and two each in `twodim` and `threedim`. No previously passing check was lost. The three remaining relative loop differences concern an unsigned cast, the byte step and a NaN-aware conditional.

Clang executed the generated parent and loop functions for 10,000 cases, including zero and negative counts, integer wraparound, infinities and NaNs. The array controls compared 11,000 complete arrays, including overlapping reads and writes. The harness changes names, a floating-point constant, stack offsets and pointer layouts to check which inputs the printer uses. These are tests of the recompiled C against independent expectations.

## Reproduce

Run with the pinned Blood tree, Clang and the trusted installed corpus. Use a separate external Blood store for each checkout. The second command reports text matches. The third builds and executes small C examples using fixed-width declarations and wrapping signed arithmetic.

```sh
D=/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests
python3 -I harness/build.py --test --lint
python3 -I harness/decompiler_native_check.py build/exsanguinate --fixtures "$D"
python3 -I harness/native_fields_check.py build/exsanguinate --fixtures "$D"
```
