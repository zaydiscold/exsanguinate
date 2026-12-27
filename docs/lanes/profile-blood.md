# Fresh PGO training reports a stale `std.list_into` in an unchanged Blood program

A nine-line directory listing reproduces the warning from Exsanguinate's release
build. Apple Clang generates two control-flow hashes under one function name.
Following the diagnostic's suggestion to recollect and merge with the matching
`xcrun llvm-profdata` leaves the same warning on this toolchain.

[Blood issue 9397](https://github.com/anomalyco/blood/issues/9397) includes the second run on dev `2be9cb629007` (0.0.25, `#ce715ede`). The same two hashes and 184-count bound appeared on that build. The unprofiled function count was 338 in the plain run and 339 in the control.

## Reproduce on macOS arm64

Tested with Blood [c537862fb438](https://github.com/anomalyco/blood/commit/c537862fb4387f676f8c5e5ebb939e36bf36c0c2)
(`0.0.25 #9444f2e6`, store `#e480e909`), Apple Clang 21.0.0
(`clang-2100.4.1.1`), and Apple LLVM 21.0.0. From the repository root, set
`TREE` to the matching Blood checkout and `COMPILER` to the built compiler.

```sh
for mode in plain trace control; do
    python3 -I harness/slot.py blood -- sh docs/blood-pgo/repro.sh "$TREE" "$COMPILER" "$mode" || exit 1
done
```

Each [run](../blood-pgo/repro.sh) creates a clean workspace and separate store,
copies only `std` and the [probe](../blood-pgo/main.blood), and runs these steps.

1. Build `probe.main --release --opt 3 --pgo generate=DIR`.
2. Run once. The probe lists its own two-file package directory 184 times and
   returns an error if any listing gives a different count.
3. Merge the fresh raw profile with `xcrun llvm-profdata merge` and inspect the
   raw and merged counts with `xcrun llvm-profdata show --counts`.
4. Build the same target with `--release --opt 3 --pgo use=FILE`, run it, and
   check the original source digest.

## Evidence

The plain run uses the default compiler driver. Training once with a single
listing yields a bound of 1. Repeating the listing 184 times matches the
application's warning exactly for this symbol.

```text
warning: pgo: 1 stale fn(s) [llvm discard bound: up to 184 count], 339 live fn(s) unprofiled across 15/29 unit(s) (coverage: provenance unknown)
  top stale: blood$std.list_into$9b1c25a3ea0a975cfddf546a2fd2b273 (up to 184)
```

The optional [Clang wrapper](../blood-pgo/trace.py) in `trace` mode forwards
the original compile unchanged. It compares each of the two input modules
byte for byte across generation and use. Both comparisons passed. Replaying
the generation flags with `-S -emit-llvm` exposes the two instrumentation
records for the same symbol.

| Definition | CFG hash | Counts shown for both raw and merged profiles |
| --- | --- | --- |
| Owner (`hidden`) | `0x0a4d0ad3efffffff` | No entry shown |
| Copy for inlining (`available_externally`) | `0x00860b4e204c806f` | `[184, 0, 0, 0]` |

Clang reports a hash mismatch for the owner with `Hash = 742261418966908927`,
the decimal form of the first hash. The copy already accounts for all 184
listings. The reported bound does not establish that 184 calls lost their
profile information.

In `control` mode a temporary wrapper replaces only the copy of
`std.list_into` with a declaration in both phases. The owner then has
`[184]` in both profiles and Blood reports zero stale functions and a zero
discard bound. The separate count of unprofiled functions goes from 339 to
340. All six binaries across the three modes returned 0.

## Scope

This isolates a reproducible interaction between Blood's cross-module copies
and LLVM instrumentation. The warning reflects a real hash mismatch even
when the source and tools stay fixed. It would help to distinguish this case
from stale training data when suggesting a remedy. Removing a copy changes
inlining opportunities, so the control alone cannot justify a compiler change.
No incorrect program results or speed difference were demonstrated.

Related upstream work covers [profile version mismatches](https://github.com/anomalyco/blood/pull/772)
and [profile provenance and stale counts](https://github.com/anomalyco/blood/pull/127).
