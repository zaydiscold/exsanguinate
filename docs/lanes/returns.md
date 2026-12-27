# Preserving an indexed copy's AArch64 result

The three return mismatches recorded in [the decompiler pass](decomp-rules.md)
came from `cpy` in [s.c](../../harness/samples/s.c) at `-O1`, `-O2` and `-Os`.
Each original function left its destination in `x0`. The generated C used
`void`, so recompiling it let Clang reuse that register. On the first failing
input at each level the generated code left a value 212 bytes above the
destination. Memory and globals agreed.

## What the decompiler can establish

The original pointer-walking rule looked for the initial pointer as an input
to a loop variable. In these builds, a shared byte offset advances through two
fixed pointers. The new rule checks the SSA graph for a load and matching
store of the same width, a common offset starting at zero and advancing by the
element width, and a loop that continues while the copied value is nonzero.
It requires the destination to be the first argument and every exit to return
with that same value in `x0`. It ignores names and runs only after other return
evidence has been considered.

Without a declaration the C output preserves that observed register value as
`return a1;`. A comment marks the original return type as unknown, and
`sigs` marks the integer result as guessed. The [regression test](../../harness/return_check.py)
builds a real `void` function and a pointer-returning one with identical
machine code. Supplying the `void` prototype removes the value and the
uncertainty comment. Cases that return the source or choose between pointers
keep their distinct results. A single store does not qualify.

## Measurements

Tested on macOS arm64 with Blood dev `2be9cb629007` (0.0.25, `#ce715ede`)
and Homebrew Clang 23.1.8. Both builds used the same isolated source snapshot
apart from the changes to `bw/sig.blood` and `bw/decomp.blood`.

| Check | Observed |
| --- | --- |
| Before, arm64 `s.c` at O1, O2 and Os | 57/58 functions agreed each time. All 300 `cpy` returns differed per level with zero skipped inputs |
| After, same three runs | 58/58 functions agreed at each level |
| After, all 32 sample libraries | 1,072/1,072 function configurations agreed, zero different, zero untested |
| Before and after, 96 command outputs across those libraries | All `functions` outputs identical. Only the three affected `sigs` and three corresponding `decomp` outputs changed |
| New independent controls | 1,800/1,800 invocations agreed across six functions, including byte and word copies |
| Blood `apps/bw/` tests | 64/64 passed |

The full run compared 321,069 invocations. The existing harness skipped 531 of
321,600 attempts when the original signaled or timed out. It also flagged
`mark` and `ptrdiff` for low output variation at all eight build settings.
These are observations on the fixture set. The counts can vary across runs.

## Reproduce

Run from the repository root on macOS with Rosetta and Homebrew LLVM. Set
`EXE` to a release build. The benchmark and its expected outcomes are unchanged. Run `python3 -I harness/roundtrip_matrix.py "$EXE" --json build/roundtrip.json` to check the complete set, or use the individual commands below.

```sh
set -eu
python3 -I harness/return_check.py "$EXE"
python3 -B harness/decompiler_native_check.py "$EXE"
python3 -B harness/dtprint_proto_check.py "$EXE"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for name in s u v w; do
    cp "harness/samples/$name.c" "$tmp/"
    sh harness/samples/build.sh "$tmp/$name"
    for arch in arm64 x86_64; do
        for opt in 0 1 2 s; do
            lib="$tmp/${name}_${arch}_$opt.dylib"
            python3 -I harness/roundtrip.py "$EXE" "$tmp/$name.c" "$lib" "$arch" 300
        done
    done
done > "$tmp/results"
cat "$tmp/results"
awk '/dylib functions/ {n++; a+=$3; b+=$5; c+=$7; d+=$10; e+=$13}
     END {print n, a, b, c, d, e; exit !(n==32 && a==1072 && a==b && !c && !d)}' "$tmp/results"
```
