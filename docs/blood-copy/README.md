# Checking a generic Vec shift in Blood

This isolates the post-loop write in `source/pkg/sleigh/context.blood` from the rest of Exsanguinate. [Blood issue 1273](https://github.com/anomalyco/blood/issues/1273) already covers a related generic shift. Its second write is in another branch. Here the second write is `v[at] = x` after the loop. The issue was open when checked on 2026-12-26 with `gh issue view 1273 --repo anomalyco/blood`.

## Observed on 2026-12-26

The lead ran the command below with dev 03387bc on macOS. The [six checks](u64-first.jsonl) include the original diagnostics and measurements. Only the compiler and std path prefixes were removed.

Both controls passed twice. The generic direct assignment failed on the edit and its repeat with identical `[access] rejected live_view` diagnostics. The checker pointed at the final `v[at] = x` on line 10 and traced the borrows to line 7, columns 16 and 9. This reproduces the ownership rejection on this revision. It overlaps issue 1273.

The fresh u64 check took 2.762 seconds and peaked at 521.03 MiB. All five subsequent checks peaked at 31.36 to 38.11 MiB. Only u64 had an empty store in this run. These numbers do not explain memory usage during a full build.

## Reproduce

From the Exsanguinate root, run

```sh
rev=03387bc887277b090c1e6f9d33672c4a271ec12a
dev="$HOME/.blood/sanguinate-dev"
python3 -B harness/copy_probe.py --compiler "$dev/blood-$rev" --std "$dev/$rev/std"
```

The runner creates a temporary workspace containing a copy of that checkout's `std` and one package named `copyprobe`. It invokes only `check probe/main.blood --no-color`. It never runs the program. The call in `main` makes the concrete argument type unambiguous. All three inputs insert 2 into [1, 3, 4] at index 1.

- **u64** replaces only the generic signature in [direct.blood](direct.blood) with a concrete signature.
- **clone** changes only the shift to `v[i] = v[i - 1].clone()`.
- **direct** uses the fixture unchanged.

Every case keeps `v.push(x.clone())`, two loop iterations and the final write. Check the raw diagnostic for the borrowed index and the conflicting write. A reproducible `live_view` on direct alone, with both controls clean, would support a variant of the known issue. A package or setup error gives no evidence about ownership.

## Reading the JSON lines

After the settings line there are up to six checks, one process at a time. **cold** starts with a fresh private Blood cache. **edit** replaces the same source file while retaining the store. **repeat** immediately rechecks the identical file and may reuse a cached verdict. These labels describe the inputs, without assuming a cache hit or flushing the OS file cache. Append `--first direct` or `--first clone` to give that case the empty store in a separate invocation. Compare like phases across runs. The first check alone cannot separate store setup from checking.

Each process gets one compiler job and one runtime thread, with daemon and toolchain switching disabled. The runner stops on a 30-second timeout or a 1536 MiB RSS threshold. It samples the compiler about every 100 ms and kills the process group on a limit. RSS can overshoot between samples. Peak RSS comes from `wait4` for the compiler process, not an aggregate of its workers. Elapsed time includes polling. Output combines stdout and stderr, capped at 16 KiB per JSON record. Exit 0 means all checks exited 0. Exit 1 means at least one check exited 1. Exit 2 signals invalid arguments, a limit or an unexpected compiler exit. Temporary files are removed on normal return and handled failures.

## Source inspection at 03387bc

The compiler distinguishes permission to copy from the way it represents the value. The following paths are relative to the matching Blood checkout.

1. `compiler/check/types/generic.blood:1018-1026` represents the indexed read as `VShape.Get`. `compiler/check/vals/operand.blood:40` materializes it as `BufGet`. `compiler/check/expr/assign.blood:50` uses `buf_set` for the write.
2. `compiler/own/types/memo.blood:330,686,715-722` maps integer kind 0 to `Bits` and parameter kind 2 to `MoveOnly`. The parameter's separate `ImplicitCopy` query honors `tg_copy`. See also `compiler/own/types/classify.blood:726-742`.
3. `compiler/own/sig/bodiless.blood:71-76,138-140,161-162` marks a non-windowed `BufGet` of a non-bits result as borrowing element storage. The `BufSet` summary carries what its value holds into the destination element. This is a plausible way for the earlier borrow to reach the later write. A trace or checker test would be needed to establish that path for this input.
4. `compiler/check/call/dot.blood:128-149,262-298` can turn an indexed clone into an explicit copy of the projected place. The standard library also uses a helper to end a container borrow in `std/vec.blood:633-646`. Its `Vec.insert_copy` at lines 585-596 shifts a tail with `copy_within`.

The diagnostic establishes the rejection. The source explanation remains a hypothesis. This probe measures checking only. It excludes code generation, linking and the full application dependency graph.

## Reversed order

On dev e53b5cd2dfb14255c34b1b4b2061b04f689830f8, the same command with matching std and `--first direct` starts with the generic shift. It fails twice and both controls pass twice. The [log](direct-first.jsonl) records a 527.92 MiB cold check and a 51.25 MiB repeat. The std directory retained its original checkout name while the checkout advanced to e53b5cd2. Neither cold run demonstrates a separate memory defect.

## Development compiler recheck

On 2026-12-27 the same six checks on dev `2be9cb629007` gave the same result.
The two direct cases returned 1 with `live_view`. All four control runs returned
0. The script returns 1 when one or more cases are rejected. The [upstream
comment](https://github.com/anomalyco/blood/issues/1273#issuecomment-8129409736)
includes the variant without a branch.
