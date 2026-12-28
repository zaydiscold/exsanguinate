# Held-out Exsanguinate and Ghidra benchmarks

Neither program had seen these functions before. We compiled released C libraries, decompiled every chosen function with both tools, compiled the resulting C again, and ran it beside the original on the same inputs. This measures the small decompiler that `exsanguinate decomp` uses today, not the [engine port](decompiler-port.md).

**Where Exsanguinate loses**

- It refused 1,118 of 3,432 vector and checksum configurations and 54 of 1,496 ordinary ones. Ghidra refused none.
- With function-start and unwind hints removed, it found 0 of 3,483 function starts in the first corpus and 0 of 3,056 in the second. Ghidra found 2,214 and 2,204. With the hints present both find nearly all of them. A [later version](lanes/discover.md) finds 3,448 and 2,900, with 23 and 106 false starts to Ghidra's 28 and 38, but these two corpora guided that work. New libraries, each measured once after the rules were fixed, are the fairer test. On the first set Ghidra won, 6,527 of 6,859 against 6,157. After the next round of work a second set went the other way, 11,813 of 12,133 against 10,636, though with 255 false starts to Ghidra's 92.
- It covers far less. The C it does print is often wrong or does not compile either: 408 of its 2,215 compiled vector outputs behave differently.

**Where it wins**

| Behaves exactly like the original | Exsanguinate | Ghidra 12.0.3 |
| --- | ---: | ---: |
| Vector and checksum code, all configurations | 1,807 of 3,432 (53%) | 1,622 (47%) |
| Ordinary C, all configurations | 827 of 1,496 (55%) | 646 (43%) |
| Vector and checksum code, of outputs that compiled | 1,807 of 2,215 (82%) | 1,622 of 2,721 (60%) |
| Ordinary C, of outputs that compiled | 827 of 870 (95%) | 646 of 765 (84%) |

Read this with care. Ghidra writes C for a person to read, not for a compiler, and about half of its ordinary outputs do not compile, most often because a call has a different number of arguments than the real function. A [shared adapter](#what-changed-in-the-shared-shim) gives both tools the same help, and an earlier version of it helped Ghidra too little: fixing that raised Ghidra from 1,408 exact results to 1,622. The result is about C that can be compiled again. It does not say which output is easier to understand.

## Test sets and scoring

The measurements use Exsanguinate SHA-256 `dbfaee66f2c78f62881ff2301f2fe561bf1f4812a3550d8ffbe480a3941c1b14` against Ghidra 12.0.3 on Apple silicon. Homebrew Clang 23.1.8 built eight configurations at `-O0`, `-O1`, `-O2` and `-Os` for arm64 and x86-64. The x86-64 comparisons ran under Rosetta. Each tool received the same symbol-bearing Mach-O shared library linked from those objects.

- **Vector and checksum corpus.** 275 functions from [cglm v0.9.6](https://github.com/recp/cglm/releases/tag/v0.9.6), 143 from the raymath header in [raylib 5.5](https://github.com/raysan5/raylib/releases/tag/5.5), and 11 checksum functions from [zlib 1.3.1](https://github.com/madler/zlib/releases/tag/v1.3.1). The roster and four seeds were frozen before the first comparison. [Frozen manifest](heldout/vector-manifest.json) SHA-256 `46c95ff8299dbd5134db47b6b88ab464e8fffb76683add103cd71103f2025fbb`.
- **Ordinary C corpus.** 110 from [musl 1.2.5](https://musl.libc.org/releases/musl-1.2.5.tar.gz), 21 from [LZ4 1.10.0](https://github.com/lz4/lz4/releases/tag/v1.10.0), 16 from [xxHash 0.8.3](https://github.com/Cyan4973/xxHash/releases/tag/v0.8.3), two from [jsmn 1.1.0](https://github.com/zserge/jsmn/releases/tag/v1.1.0), and 38 from a frozen [utf8.h upstream snapshot](https://github.com/sheredom/utf8.h/tree/7b5bb1c6da23e990769c81c55d90a7ee6a42cedc). The numbered releases contribute 149 functions and the snapshot contributes 38. The roster and seeds were frozen before either decompiler ran on this corpus. [Frozen manifest](heldout/ordinary-manifest.json) SHA-256 `fb0e135ddccf06d6038c0f3e9cb6312da542e8a0c874a6e20ace1ba2eeedc51f`. The set covers strings, wide characters, bounded UTF-8, JSON, compression, noncryptographic hashing, integer and bit operations, and sorting with callbacks. The musl adaptation namespaces symbols, supplies Apple-compatible headers, and maps the smoothsort trailing-zero operation to Clang's intrinsic.

Each function configuration uses 24 deterministic inputs and the original calling convention. The generated data includes matrices, text, code points, JSON, byte buffers, LZ4 blocks compressed by the original library, and buffers for callback-based routines. The comparison observes returns and writable argument storage. Ordinary pointer returns into test buffers and tokenizer cursors are normalized to offsets. Observable size outputs are compared. The observed regions exclude unrelated global side effects and floating-point status flags.

**Exact** means every trial's measured bytes match. **1 ULP** keeps exact comparisons for integers, pointers and untyped memory. For known float or double return elements and known float buffer elements, it also accepts two NaNs or finite values within one ULP. Signed zeros are equivalent in that comparison. Infinity must match exactly. A runtime signal or timeout fails both scores.

**Emitted** includes bodies the tool marked incomplete. **Refused** covers incomplete or missing bodies and bypasses compilation. **Compiled** counts objects accepted by Clang. **Differs exactly** includes execution failures. The configuration summaries record original baseline runs and the vector corpus's forwarding and mutation controls.

## What changed in the shared shim

- **Ghidra data.** The Java postscript records each function's `HighFunction.getGlobalSymbolMap()` entries with name, Ghidra type, storage address and size. It records printed-token and p-code storage evidence, plus direct-call addresses and prototypes. The shim uses the original-image displacement and a typed lvalue. It supports compatible `DAT_`, wider `_DAT_`, `UNK_`, `PTR_`, string names and named objects. It uses sized p-code accesses for overlapping names where that evidence is stronger than a one-byte unknown listing label. Pointers remain pointer-valued lvalues and supported arrays keep their extent. Unsupported storage types and incomplete evidence stay in the diagnostics.
- **Exsanguinate data.** A `data_` token already encodes an image address. The shim validates it against a mapped segment and applies the original-image displacement. The token carries no recovered type or extent. Its emitted casts and dereferences supply the interpretation.
- **Callees in both directions.** Recognized public calls use original prototypes. Named private calls and address-derived calls such as `FUN_` can target the original function in the loaded image. The shim prefers an original signature and otherwise uses an emitted header or Ghidra's recorded prototype. Either candidate can therefore call original dependencies. The test measures one decompiled function at its original interface with those dependencies available.
- **Subpieces in both directions.** Simple addressable `value._offset_width_` expressions are lowered to little-endian byte-copy reads and writes at widths 1, 2, 4, 8 and 16. Floating-point writes preserve the bit pattern. Unsupported lvalue expressions, pseudo-array assignments, implicit vector lane types and aggregate return conventions remain visible in the results.
- **Both directions reviewed.** Both candidates use the same Clang settings, system headers, C width aliases, sign and zero extension, carry and overflow, supported `CONCAT` and `SUB` operations, floating-point bit helpers, `ABS`, `SQRT`, and scalar `NEON_fminnm`/`NEON_fmaxnm`. Ghidra supplies typed data and overlap metadata and gets a rewrite for its subpiece notation. Exsanguinate supplies address tokens and uses the processor-runtime functions named in its emitted C. The shim preserves both tools' function headers.

### Vector and checksum corpus

| Tool | Build | Emitted | Compiled | Exact | 1 ULP | Differs exactly | Refused | Compile failed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Ghidra | arm64-O0 | 429 | 383 | 213 | 220 | 170 | 0 | 46 |
| Ghidra | arm64-O1 | 429 | 379 | 216 | 223 | 163 | 0 | 50 |
| Ghidra | arm64-O2 | 429 | 369 | 197 | 204 | 172 | 0 | 60 |
| Ghidra | arm64-Os | 429 | 366 | 192 | 199 | 174 | 0 | 63 |
| Ghidra | x86_64-O0 | 429 | 318 | 188 | 189 | 130 | 0 | 111 |
| Ghidra | x86_64-O1 | 429 | 297 | 215 | 218 | 82 | 0 | 132 |
| Ghidra | x86_64-O2 | 429 | 304 | 203 | 206 | 101 | 0 | 125 |
| Ghidra | x86_64-Os | 429 | 305 | 198 | 201 | 107 | 0 | 124 |
| **Ghidra total** |  | 3,432 | 2,721 | 1,622 | 1,660 | 1,099 | 0 | 711 |
| Exsanguinate | arm64-O0 | 429 | 323 | 233 | 233 | 90 | 92 | 14 |
| Exsanguinate | arm64-O1 | 429 | 321 | 239 | 239 | 82 | 98 | 10 |
| Exsanguinate | arm64-O2 | 429 | 296 | 219 | 219 | 77 | 124 | 9 |
| Exsanguinate | arm64-Os | 429 | 296 | 219 | 219 | 77 | 124 | 9 |
| Exsanguinate | x86_64-O0 | 429 | 312 | 252 | 252 | 60 | 70 | 47 |
| Exsanguinate | x86_64-O1 | 429 | 241 | 233 | 233 | 8 | 184 | 4 |
| Exsanguinate | x86_64-O2 | 429 | 213 | 206 | 206 | 7 | 213 | 3 |
| Exsanguinate | x86_64-Os | 429 | 213 | 206 | 206 | 7 | 213 | 3 |
| **Exsanguinate total** |  | 3,432 | 2,215 | 1,807 | 1,807 | 408 | 1,118 | 99 |

### Ordinary C corpus

| Tool | Build | Emitted | Compiled | Exact | 1 ULP | Differs exactly | Refused | Compile failed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Ghidra | arm64-O0 | 187 | 100 | 97 | 97 | 3 | 0 | 87 |
| Ghidra | arm64-O1 | 187 | 95 | 91 | 91 | 4 | 0 | 92 |
| Ghidra | arm64-O2 | 187 | 88 | 84 | 84 | 4 | 0 | 99 |
| Ghidra | arm64-Os | 187 | 93 | 87 | 87 | 6 | 0 | 94 |
| Ghidra | x86_64-O0 | 187 | 107 | 86 | 86 | 21 | 0 | 80 |
| Ghidra | x86_64-O1 | 187 | 98 | 71 | 71 | 27 | 0 | 89 |
| Ghidra | x86_64-O2 | 187 | 90 | 65 | 65 | 25 | 0 | 97 |
| Ghidra | x86_64-Os | 187 | 94 | 65 | 65 | 29 | 0 | 93 |
| **Ghidra total** |  | 1,496 | 765 | 646 | 646 | 119 | 0 | 731 |
| Exsanguinate | arm64-O0 | 187 | 109 | 104 | 104 | 5 | 1 | 77 |
| Exsanguinate | arm64-O1 | 187 | 115 | 109 | 109 | 6 | 2 | 70 |
| Exsanguinate | arm64-O2 | 187 | 109 | 103 | 103 | 6 | 9 | 69 |
| Exsanguinate | arm64-Os | 187 | 106 | 101 | 101 | 5 | 8 | 73 |
| Exsanguinate | x86_64-O0 | 187 | 107 | 103 | 103 | 4 | 1 | 79 |
| Exsanguinate | x86_64-O1 | 187 | 115 | 109 | 109 | 6 | 4 | 68 |
| Exsanguinate | x86_64-O2 | 187 | 106 | 100 | 100 | 6 | 17 | 64 |
| Exsanguinate | x86_64-Os | 187 | 103 | 98 | 98 | 5 | 12 | 72 |
| **Exsanguinate total** |  | 1,496 | 870 | 827 | 827 | 43 | 54 | 572 |

### Vector and checksum discovery

| Build | Reference | Ghidra stripped | Exsanguinate stripped | Ghidra without hints | Exsanguinate without hints |
| --- | --- | --- | --- | --- | --- |
| arm64-O0 | 446 | 446 / 0 / 10 | 446 / 0 / 10 | 444 / 2 / 10 | 0 / 446 / 0 |
| arm64-O1 | 430 | 430 / 0 / 0 | 430 / 0 / 0 | 21 / 409 / 0 | 0 / 430 / 0 |
| arm64-O2 | 430 | 430 / 0 / 0 | 430 / 0 / 0 | 20 / 410 / 0 | 0 / 430 / 0 |
| arm64-Os | 432 | 432 / 0 / 0 | 432 / 0 / 0 | 23 / 409 / 0 | 0 / 432 / 0 |
| x86_64-O0 | 453 | 453 / 0 / 13 | 453 / 0 / 13 | 447 / 6 / 13 | 0 / 453 / 0 |
| x86_64-O1 | 430 | 430 / 0 / 0 | 430 / 0 / 0 | 418 / 12 / 0 | 0 / 430 / 0 |
| x86_64-O2 | 430 | 430 / 0 / 3 | 430 / 0 / 0 | 418 / 12 / 3 | 0 / 430 / 0 |
| x86_64-Os | 432 | 432 / 0 / 2 | 432 / 0 / 0 | 423 / 9 / 2 | 0 / 432 / 0 |
| **Total** | 3,483 | 3,483 / 0 / 28 | 3,483 / 0 / 23 | 2,214 / 1,269 / 28 | 0 / 3,483 / 0 |

### Ordinary C discovery

| Build | Reference | Ghidra stripped | Exsanguinate stripped | Ghidra without hints | Exsanguinate without hints |
| --- | --- | --- | --- | --- | --- |
| arm64-O0 | 468 | 467 / 1 / 8 | 468 / 0 / 8 | 458 / 10 / 8 | 0 / 468 / 0 |
| arm64-O1 | 347 | 343 / 4 / 7 | 347 / 0 / 0 | 173 / 174 / 7 | 0 / 347 / 0 |
| arm64-O2 | 348 | 340 / 8 / 7 | 348 / 0 / 0 | 174 / 174 / 6 | 0 / 348 / 0 |
| arm64-Os | 369 | 369 / 0 / 6 | 369 / 0 / 0 | 194 / 175 / 6 | 0 / 369 / 0 |
| x86_64-O0 | 462 | 462 / 0 / 8 | 462 / 0 / 8 | 387 / 75 / 8 | 0 / 462 / 0 |
| x86_64-O1 | 346 | 346 / 0 / 3 | 346 / 0 / 0 | 239 / 107 / 3 | 0 / 346 / 0 |
| x86_64-O2 | 348 | 348 / 0 / 0 | 348 / 0 / 0 | 233 / 115 / 0 | 0 / 348 / 0 |
| x86_64-Os | 368 | 368 / 0 / 0 | 368 / 0 / 0 | 346 / 22 / 0 | 0 / 368 / 0 |
| **Total** | 3,056 | 3,043 / 13 / 39 | 3,056 / 0 / 16 | 2,204 / 852 / 38 | 0 / 3,056 / 0 |

### Reduced examples

| Tool | Build | Function | Reproduced observation |
| --- | --- | --- | --- |
| Ghidra | arm64-O2 | [`MatrixIdentity`](heldout/examples/ghidra-arm64-O2-MatrixIdentity/emitted.c) | Writes through an explicit output argument when the original uses a hidden return register. [Reproduction](heldout/examples/ghidra-arm64-O2-MatrixIdentity/execute.json) |
| Ghidra | arm64-O2 | [`QuaternionIdentity`](heldout/examples/ghidra-arm64-O2-QuaternionIdentity/emitted.c) | Prints an invalid array return declarator. [Reproduction](heldout/examples/ghidra-arm64-O2-QuaternionIdentity/compile.json) |
| Ghidra | arm64-O2 | [`Vector3Add`](heldout/examples/ghidra-arm64-O2-Vector3Add/emitted.c) | Returns a scalar float for a three-float result. [Reproduction](heldout/examples/ghidra-arm64-O2-Vector3Add/execute.json) |
| Ghidra | arm64-O2 | [`glmc_mat3_mulv`](heldout/examples/ghidra-arm64-O2-glmc_mat3_mulv/emitted.c) | Changes bytes in the output buffer of a matrix-vector multiply. [Reproduction](heldout/examples/ghidra-arm64-O2-glmc_mat3_mulv/execute.json) |
| Ghidra | arm64-O2 | [`glmc_vec4_mul`](heldout/examples/ghidra-arm64-O2-glmc_vec4_mul/emitted.c) | Changes bytes in the output buffer of a component-wise multiply. [Reproduction](heldout/examples/ghidra-arm64-O2-glmc_vec4_mul/execute.json) |
| Ghidra | arm64-O2 | [`glmc_mat4_inv`](heldout/examples/ghidra-arm64-O2-glmc_mat4_inv/emitted.c) | Assigns the result to a C array. [Reproduction](heldout/examples/ghidra-arm64-O2-glmc_mat4_inv/compile.json) |
| Ghidra | x86_64-O2 | [`glmc_vec3_cross`](heldout/examples/ghidra-x86_64-O2-glmc_vec3_cross/emitted.c) | The subpiece rewrite succeeds. The emitted insertps intrinsic still lacks a portable declaration. [Reproduction](heldout/examples/ghidra-x86_64-O2-glmc_vec3_cross/compile.json) |
| Ghidra | arm64-O2 | [`glmc_vec2_fract`](heldout/examples/ghidra-arm64-O2-glmc_vec2_fract/emitted.c) | Produces different bytes in the destination vector on a seeded input. [Reproduction](heldout/examples/ghidra-arm64-O2-glmc_vec2_fract/execute.json) |
| Ghidra | arm64-O2 | [`crc32_z`](heldout/examples/ghidra-arm64-O2-crc32_z/emitted.c) | Prints an unresolved CRC32 instruction helper. [Reproduction](heldout/examples/ghidra-arm64-O2-crc32_z/compile.json) |
| Ghidra | x86_64-O2 | [`Vector2Rotate`](heldout/examples/ghidra-x86_64-O2-Vector2Rotate/emitted.c) | Prints a call to the sine/cosine helper without the angle. [Reproduction](heldout/examples/ghidra-x86_64-O2-Vector2Rotate/compile.json) |
| Exsanguinate | arm64-O2 | [`MatrixIdentity`](heldout/examples/exsanguinate-arm64-O2-MatrixIdentity/emitted.c) | Reports an unsupported hidden aggregate return. [Reproduction](heldout/examples/exsanguinate-arm64-O2-MatrixIdentity/decompile.json) |
| Exsanguinate | arm64-O2 | [`FloatEquals`](heldout/examples/exsanguinate-arm64-O2-FloatEquals/emitted.c) | Reports an untranslated instruction in a scalar comparison. [Reproduction](heldout/examples/exsanguinate-arm64-O2-FloatEquals/decompile.json) |
| Exsanguinate | x86_64-O2 | [`glmc_vec4_mul`](heldout/examples/exsanguinate-x86_64-O2-glmc_vec4_mul/emitted.c) | Reports an untranslated instruction in a vector multiply. [Reproduction](heldout/examples/exsanguinate-x86_64-O2-glmc_vec4_mul/decompile.json) |
| Exsanguinate | arm64-O0 | [`QuaternionSlerp`](heldout/examples/exsanguinate-arm64-O0-QuaternionSlerp/emitted.c) | Refuses a call-result location. [Reproduction](heldout/examples/exsanguinate-arm64-O0-QuaternionSlerp/decompile.json) |
| Exsanguinate | arm64-O2 | [`Vector3Angle`](heldout/examples/exsanguinate-arm64-O2-Vector3Angle/emitted.c) | Sends eight arguments to the two-argument atan2f. [Reproduction](heldout/examples/exsanguinate-arm64-O2-Vector3Angle/compile.json) |
| Exsanguinate | arm64-O2 | [`adler32`](heldout/examples/exsanguinate-arm64-O2-adler32/emitted.c) | Passes an integer in place of the checksum buffer pointer. [Reproduction](heldout/examples/exsanguinate-arm64-O2-adler32/compile.json) |
| Exsanguinate | arm64-O0 | [`glmc_mat3_identity`](heldout/examples/exsanguinate-arm64-O0-glmc_mat3_identity/emitted.c) | Passes an integer address to the libc memory routine. [Reproduction](heldout/examples/exsanguinate-arm64-O0-glmc_mat3_identity/compile.json) |
| Exsanguinate | arm64-O2 | [`Vector2Add`](heldout/examples/exsanguinate-arm64-O2-Vector2Add/emitted.c) | Returns one float for a two-float result. [Reproduction](heldout/examples/exsanguinate-arm64-O2-Vector2Add/execute.json) |
| Exsanguinate | arm64-O2 | [`Vector3Normalize`](heldout/examples/exsanguinate-arm64-O2-Vector3Normalize/emitted.c) | Changes the return bytes for normalized three-component output. [Reproduction](heldout/examples/exsanguinate-arm64-O2-Vector3Normalize/execute.json) |
| Exsanguinate | x86_64-O2 | [`QuaternionFromMatrix`](heldout/examples/exsanguinate-x86_64-O2-QuaternionFromMatrix/emitted.c) | Crashes when called through the original signature. [Reproduction](heldout/examples/exsanguinate-x86_64-O2-QuaternionFromMatrix/execute.json) |

The discovery cells list hits, misses and extras. The reference counts unique `__TEXT,__text` addresses in a symbol-bearing link of the same objects. A stripped copy retains normal Mach-O hints. A second copy masks `LC_FUNCTION_STARTS` and unwind sections while preserving text bytes and their load address. An extra is an address absent from the symbol-table reference.

[Adapter checks](heldout/adapter-verification.txt) cover scalar, pointer, string-array and overlapping data aliases, byte-copy subpieces, odd-byte concatenation, and the one-ULP and NaN rules.

## Remaining failure causes

### Vector and checksum corpus

- **Ghidra, compile failed.** 295 unprovided intrinsic or callee declaration, 176 recovered aggregate used as scalar or invalid C array syntax, 134 other C diagnostic, 91 call argument count, 15 missing type, global, or register temporary.
- **Ghidra, differed.** 685 return value, 259 argument memory, 155 candidate signal or timeout.
- **Exsanguinate, refused.** 984 has an instruction with no translation, 84 uses result of a call, 50 writes a large result through a hidden pointer.
- **Exsanguinate, compile failed.** 60 integer or pointer type mismatch, 39 call argument count.
- **Exsanguinate, differed.** 405 return value, 3 candidate signal or timeout.

### Ordinary C corpus

- **Ghidra, compile failed.** 396 call argument count, 213 integer or pointer type mismatch, 40 recovered aggregate used as scalar or invalid C array syntax, 34 unprovided intrinsic or callee declaration, 26 missing type, global, or register temporary, 22 other C diagnostic.
- **Ghidra, differed.** 112 return value, 5 candidate signal or timeout, 2 argument memory.
- **Exsanguinate, refused.** 37 has an instruction with no translation, 8 uses two results of a call, 5 reads or writes its caller's stack, 4 passes on two results of a function that returns one.
- **Exsanguinate, compile failed.** 444 integer or pointer type mismatch, 102 call argument count, 26 missing type, global, or register temporary.
- **Exsanguinate, differed.** 43 return value.

The reduced examples use one emitted function per library or compilation. Runtime reproductions use the first failing trial and refusals rerun the single entry address. Their logs retain commands with `$REPO` standing for the repository path. The [upstream notices](heldout/UPSTREAM-LICENSES.txt) accompany the published source examples.

## Cost and size

### Native program measurements

Only the two decoding rows compare equal work, because both sides produce identical output there. In the decompilation rows Ghidra does much more analysis and completes more functions, so those rows show what each program costs to run, not how efficient it is.

| Workload | Tool | Billion retired instructions | User CPU (s) | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Decode and raw p-code, arm64 | Exsanguinate | 1.030 [1.027–1.032] | 0.050 [0.050–0.050] | 21.89 [21.14–23.33] |
| Decode and raw p-code, arm64 | Ghidra C++ | 1.392 [1.386–1.393] | 0.090 [0.080–0.090] | 28.52 [28.39–28.83] |
| Decode and raw p-code, x86_64 | Exsanguinate | 0.793 [0.792–0.793] | 0.040 [0.040–0.040] | 22.69 [21.83–24.84] |
| Decode and raw p-code, x86_64 | Ghidra C++ | 1.316 [1.316–1.317] | 0.080 [0.080–0.080] | 30.02 [29.78–30.08] |
| Native decompilation, arm64 | Exsanguinate | 0.372 [0.371–0.378] | 0.020 [0.020–0.020] | 9.02 [8.83–9.38] |
| Native decompilation, arm64 | Ghidra C++ | 3.183 [3.167–3.208] | 0.275 [0.260–0.290] | 64.62 [64.58–64.80] |
| Native decompilation, x86_64 | Exsanguinate | 0.979 [0.978–0.982] | 0.050 [0.050–0.060] | 10.88 [10.64–11.39] |
| Native decompilation, x86_64 | Ghidra C++ | 5.111 [5.104–5.133] | 0.490 [0.460–0.520] | 89.14 [88.78–89.36] |

### Whole-tool measurements

| Input | Tool | Billion retired instructions | User CPU (s) | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: |
| arm64 | Exsanguinate | 0.372 [0.371–0.389] | 0.020 [0.020–0.020] | 8.93 [8.73–9.47] |
| arm64 | Ghidra measured processes | 123.399 [122.180–138.334] | 10.420 [9.820–12.950] | 562.27 [517.58–621.56] |
| x86_64 | Exsanguinate | 0.984 [0.978–0.993] | 0.050 [0.050–0.050] | 10.96 [10.59–11.22] |
| x86_64 | Ghidra measured processes | 144.354 [139.970–172.334] | 11.590 [11.310–15.790] | 628.20 [603.56–662.70] |

### Installed sizes

| Measured item | Logical bytes |
| --- | ---: |
| Exsanguinate executable | 5,128,009 |
| Ghidra C++ console oracle | 4,087,352 |
| Ghidra C++ SLEIGH judge | 629,296 |
| Stock Ghidra native decompiler | 3,190,904 |
| Ghidra headless launcher | 1,684 |
| Full Ghidra distribution | 866,285,355 |
| Ghidra processor definitions | 26,205,042 |
| External JDK | 388,611,452 |


Each cost row uses six alternating pairs. Values are medians with minimum and maximum in brackets. The host is Apple silicon and was shared during measurement. The saved samples include load averages. The comparisons use retired instructions, user CPU and peak RSS from `/usr/bin/time -l`. Darwin reports user time to hundredths of a second. Wall time is recorded in the raw logs and excluded from the comparisons.

- **Decode and raw p-code.** The repository's existing C decode input was built at `-O2` for both targets and repeated to about 240 kB. The native stock SLEIGH judge uses the existing `slajudge.cc` adapter and Ghidra 12.0.3 C++ objects. The harness verified full output equality before timing and verified decoded instruction counts, p-code counts and checksums on each timed run. The arm64 workload decoded 59,925 instructions and 309,495 p-code operations. The x86-64 workload decoded 66,802 instructions and 571,762 operations. Exsanguinate retired 26.0% and 39.8% fewer instructions on these two workloads, respectively.
- **Native decompilation.** Each side is one native process. The C++ console oracle loads the same `-O2` file's mapped section bytes through its XML input and requests the same 430 text entries Exsanguinate attempted on each architecture. This includes native startup, loading, analysis, C emission and output writing. Ghidra C++ printed 426 arm64 and 428 x86-64 C bodies identified by their entry labels. Exsanguinate emitted 306 and 217 complete bodies on those address sets. Ghidra C++ uses a flat byte image with explicit entry symbols, without the full Mach-O loader's import metadata. The comparison measures cost to attempt the same input functions with different analysis and completion behavior.
- **Whole tool.** The same two linked files went through `exsanguinate decomp` and normal Ghidra `analyzeHeadless` import, analysis and C export. Ghidra started a fresh JVM and a fresh headless project for each sample. Exsanguinate printed its listing and Ghidra wrote one C file per selected entry, so the measured workflows have different output and analysis scope. Darwin's retired-instruction count for a shell omits its child processes. The whole-tool table sums the Ghidra launcher, two startup JVM calls, the main JVM and the native decompiler workers timed separately. The runs observed three native worker launches per arm64 input and five per x86-64 input. Auxiliary shell children and the timing wrappers are outside that instruction sum. User CPU and peak RSS come from the outer launcher measurement. The separately saved uninstrumented runs provide a check on the effect of the worker wrapper.

The installed size rows report logical file bytes. The Ghidra distribution includes the desktop and other features, and the headless launcher is only the script. The C++ binaries are local judges or the installed native worker. Exsanguinate's executable can run the measured decompilation without the Ghidra installation. The explicit raw SLEIGH workload supplies an external processor definition. The JDK and processor catalogs are listed separately to show where they enter the measurements.

## Reproduce

Use Ghidra 12.0.3 at `/Applications/ghidra_12.0.3`, Homebrew LLVM, JDK 25 and Rosetta. Place the pinned binary in `build/exsanguinate` or copy it into each evidence folder before freezing. The harness verifies it. Each decompilation and score command runs a single configuration.

```sh
base=build/parallel/bench/reproduce
python3 -B -I harness/heldout_check.py freeze --folder "$base/vector"
python3 -B -I harness/heldout_check.py freeze-ordinary --folder "$base/ordinary"
for corpus in vector ordinary; do
  for target in arm64 x86_64; do
    for opt in O0 O1 O2 Os; do
      python3 -B -I harness/heldout_check.py decompile --folder "$base/$corpus" --arch "$target" --opt "$opt"
      python3 -B -I harness/heldout_check.py score --folder "$base/$corpus" --arch "$target" --opt "$opt"
    done
  done
  python3 -B -I harness/heldout_check.py no-hints --folder "$base/$corpus"
  python3 -B -I harness/heldout_check.py summarize --folder "$base/$corpus"
done
cp docs/heldout/example-selection.json "$base/vector/example-selection.json"
python3 -B -I harness/heldout_check.py examples --folder "$base/vector"
python3 -B -I harness/cost_bench.py size --folder "$base/vector"
python3 -B -I harness/cost_bench.py decode --folder "$base/vector"
python3 -B -I harness/cost_bench.py decomp --folder "$base/vector"
python3 -B -I harness/cost_bench.py whole --folder "$base/vector"
python3 -B -I harness/cost_bench.py whole-processes --folder "$base/vector"
```

The cost harness uses the existing `build/oracle/decomp` and `build/oracle/obj` from the [C++ oracle build](../harness/oracle_build.sh). Cost measures the vector-corpus input and the separate raw decode fixture. The expanded metadata export is disabled for cost runs, preserving the first run's measured workflow.

[Vector summary](heldout/vector-summary.json) · [Ordinary C summary](heldout/ordinary-summary.json) · [First-round summary](heldout/first-round-summary.json) · [Timing samples and sizes](heldout/cost-summary.json)
