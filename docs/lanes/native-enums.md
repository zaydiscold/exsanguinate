# Typed literals in the native C trial

The native datatest printer now uses named enum fields in equality and masked zero tests. A mapped float store prints a decimal that rounds back to the bits in the store. These changes apply in `datatest trial`. The XML matcher, expected text, input images, and behavior of the standalone native decompiler are unchanged.

## Source and adaptations

The reference is [Ghidra 12.0.3](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp), IP GHIDRA, under the [Apache License 2.0](../../LICENSE-GHIDRA.txt). Paths below are relative to that C++ directory. Each adapted source carries its license notice.

* `dtprint_enum.blood` translates `address.cc` lines 800–810 (`coveringmask`), `type.cc` lines 1365–1414, 1516–1549 and 2278–2284 (`TypeEnum::getMatches`, `TypeEnum::assignValues`, `TypePartialEnum::getMatches`) and `printc.cc` lines 1666–1687 (`PrintC::pushEnumConstant`). A sorted vector replaces the ordered map. Implicit values follow the largest explicit value. A partial match cannot print only some of the bits. The second search uses the width-limited complement.
* `dtprint_enum_fields.blood` binds that renderer to the local native trial. It uses the natural field alignment rule in `TypeStruct::assignFieldOffsets` and the default enum width in `TypeFactory::setupSizes` in `type.cc`. A declaration must exist at the print position. A stack object requires an actual stack-offset argument to a typed call. A pointer argument requires a matching parameter slot. Widening a zero test also moves the mask into the parent enum's bit positions.
* `dtprint_float.blood` adapts `FloatFormat::printDecimal` in `float.cc` lines 427–461 and `PrintC::push_float` in `printc.cc` lines 1380–1422. It tries 6–9 significant digits for binary32 and 15–17 for binary64. A finite spelling must round-trip directly and through a C double literal. Signed zero and signed infinity are preserved. The rendering follows Ghidra's NaN spellings, which omit payloads. A short straight-line evaluation restores the negative x86 indefinite result only when a division of two zeros reaches a unique store. Unknown inputs do not establish that result.
* `dtprint_float_sign.blood` adapts `TypeOp::floatSignManipulation` in `typeop.cc` lines 153–176 and `RuleFloatSign::applyOp` in `ruleaction.cc` lines 10715–10758. A bitwise change to a floating-point sign becomes negation or absolute value only when the result is read as a float. A strict comparison can replace an ordered inequality with its matching NaN guard. Integer and SIMD arguments use separate slot numbers. The x86 register map follows `Ghidra/Processors/x86/data/languages/ia.sinc` lines 19–25.

## Reproduction

Run from the project root with the pinned Blood toolchain and installed XML samples.

```sh
D=/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests
python3 -I harness/build.py --lint --test
python3 -I harness/dtprint_enum_check.py build/exsanguinate --fixtures "$D"
python3 -I harness/decompiler_native_check.py build/exsanguinate --fixtures "$D"
```

The isolated 2026-12-27 baseline at `1ba4486` emitted C for 55 of 62 samples. It passed 169 of the 530 original XML checks, with 293 mismatches and 68 skipped checks. The enum and typed global store changes alone produced 188 passes, 274 mismatches and the same 68 skips. All five enum checks and all fourteen float store checks passed.

The focused harness moves the supplied samples and renames their declarations. Clang compiles all five generated enum functions after lowering the four-byte pseudo-field and binding the initializer and event calls to local recording functions. The test compares 50,355 branch outcomes, including the event argument and whether each path made a call. It accepts both arm orders. Five negative controls invert the predicates without swapping their arms, so each one must trigger an event for an all-zero input. No input machine code runs.

Control-flow rendering can flatten nested branches into an `else if` chain. The scalar printer expands that chain before checking which floating-point assignments reach a use. It can then eliminate redundant copies and factor an identical constant assignment shared by both arms. The combined renderer recovered all ten scalar cast matches without changing floating-point widths.

The harness also varies read-only floating-point data for 200 bitwise round trips. Contradictory enum members, unsupported expressions, late declarations, overlapping global maps and mismatched store widths must leave the affected expressions untyped.

## Boundaries

An unknown call can still consume incoming integer registers beyond those named in the selected function's prototype. Those values remain present. The enum path supports a single unambiguous object and naturally aligned scalar fields. Packed, nested and ambiguous layouts retain their previous output. A stack subfield such as `._4_4_` is Ghidra's pseudo-C notation for four bytes starting at offset four. It needs an explicit extraction to compile as standard C. No benchmark or general decompilation coverage claim follows from these samples.

## Scalar conversion verification

The complete isolated pass with the typed cast, branch merge and sign rules reached 200/530 checks. Pairing by XML filename and original check index found 31 gains and no losses. The gains were five enum expressions, fourteen global stores, ten scalar casts and two unsigned integer conversions. The unchanged 55 emitted programs had 262 mismatches. Seven refused programs account for 68 skipped checks. The isolated build used inert versions of the two parallel integration hooks for composite fields and call naming. The combined tree must be measured separately.

The focused harness compiles the five emitted scalar functions from `floatcast.xml` and `floatconv.xml` with Clang, supplying fixed-width type aliases and a floating-point absolute value definition. Seeded inputs cover each conditional, signed zeros, infinities and NaNs. All 50,000 sampled results agreed with independent arithmetic, including unordered comparisons. For NaN arithmetic the check compares the class only. The test does not execute input machine code.

The remaining scalar conversion mismatch is deliberate. The first conversion multiplies a binary32 input by `-0.001f`. Ghidra's expected text uses `-0.001`. The suffix matters when the output is compiled as C. For a converted operand of five, the suffixed result is `-0.005000000353902578`. A double multiplication rounded to binary32 instead gives `-0.004999999888241291`. The generated expression keeps binary32 multiplication, and the original text check records a mismatch.

## Typed character copies

The string pass uses the same Ghidra 12.0.3 reference as the scalar pass. [constseq.cc](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/constseq.cc#L108-L178) supplies the byte assembly, four-element minimum and copy selection rules. [HeapSequence::buildStringCopy](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Decompiler/src/decompile/cpp/constseq.cc#L698-L763) supplies the reconstruction of the destination index.

The native emitter already combines consecutive constant stores in one SSA block. The trial now recovers the declared character type, destination and count for those copies. An individual integer store can also contain a complete literal. A local array requires an observed stack address passed to a declared receiver. A record member requires a matching offset and sufficient space in the field. A pointer field must be the only character pointer in the record, and its actual load must match the layout. Mapped global stores must cover one contiguous region exactly once. The pass checks visibility at each print position.

Embedded zeroes split the write at the terminator. The element counts preserve unterminated writes, including those followed by a later edit. A loaded pointer may be substituted only at an immediate, single use. Splitting a write through a pointer field would reload that pointer between writes, so the printer keeps the original copy. Two-byte and four-byte character arrays require aligned offsets and complete code units. The wide decoder accepts ASCII code points only. Narrow mapped literals require valid UTF-8. Unsupported layouts retain the original C.

On 2026-12-27 the private build passed lint and all 334 Blood tests. The reproduction commands above also run the string checks. Apple Clang 21 compiled all twelve functions emitted from `stackstring.xml` and `heapstring.xml` as C11 with local receivers and standard library bindings for the copy operations. The harness checks all 256 byte edits, 148 combinations of branch selectors and signed displacements, the two global branches and return values, the structure fields and the exact bytes of the wide copies. It also relocates both samples, renames declarations and checks incorrect fields, character widths and array extents. Only the generated C runs.

The paired comparison used the same private sources with and without the character transport and string rendering hooks. This snapshot already included other changes since the scalar snapshot above and used inert composite hooks. Both configurations produced 57 of 62 programs and skipped 43 checks. Pairing each XML filename and check index gave 229 to 249 passes out of 530, with 20 gains and zero losses. The 238 remaining mismatches include one intentional spelling difference. All 14 stack checks and six of seven heap checks passed. These numbers describe the isolated builds only.

`heapstring.xml` check 6 expects an `L` literal copied for 16 bytes into eight two-byte characters. With four-byte `wchar_t`, those 16 bytes would contain only the first four characters. The trial uses a C11 `u` literal and the original byte count. The harness verifies both that the two spellings differ in memory and that the emitted copy preserves all eight code units and the neighboring bytes. The original XML and its matcher remain unchanged.

The AArch64 hidden-result example in `retspecial.xml` still stops before rendering. Support requires carrying the indirect result register through both sides of the call. The character pass leaves this refusal intact.
