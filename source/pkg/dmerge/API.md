# From SSA to named variables

Use `Dep { name: "dmerge", caps: [.Fs, .Env, .Stdio] }`. IDs are u32 and missing IDs are `dmerge.NIL`. Keep one `Merge` and one `ScopeLocal` per function. The graph and its covers belong to `dcore.Funcdata`. The next consumer needs the same graph, merge state and scope.

## Preparing the state

1. Start with `let s = dmerge.ScopeLocal {}`. Call `s.load_storage(f,language)` for spaces, registers, joins and guards, then `s.load_types(mut types)?` for interned types. Set the local window, local ranges, parameter ranges, growth direction and parameter bounds from the calling convention. Supply existing symbols, recommendations and locked call parameter names. A symbol has one or more entries with inclusive use ranges. An empty range list means the mapping is valid for all uses.
2. Use `let m = dmerge.Merge.new(f,types,var_types)?`. Give one type ID per varnode. The adapter collects active calls and guarded stores. For existing bindings, fill `m.nodes[v]` with the entry ID, symbol ID, offset, isolation and aggregate information before assigning highs. The symbol IDs index `s.symbols`. A symbol offset of -1 denotes the whole symbol.
3. Supply `m.local_types[op]` in output then input order when the operation has local type constraints. Supply `m.read_facing` and `m.def_facing` for resolved partial unions. The standalone replay reads these facts from the live function. Without local type facts, adjacency uses an opcode fallback. For a dynamic mapping, the caller supplies `SymbolEntry.dynamic_vn` or `Recommendation.vn` from dynamic hash resolution.
4. Run `s.action_restructure_varnode(mut f,mut m,pass)?` while recovering stack variables. `RestructurePass` controls alias analysis after the initial pass, type recovery and jump-table recovery. The return value reports changed varnode properties. `s.action_restructure_high(mut f,mut m,pass)?` repeats discovery using high types. Ghidra 12.0.3 has no separate high restructuring action. That path has a native test only.

## Actions and readback

Use `let entries = s.multi_entries(f)`, then `m.apply(mut f,0,entries)?` for the entire merge sequence. Individual stage numbers follow the dispatcher order below.

| Stage | Operation |
| --- | --- |
| 1 | Assign highs |
| 2 | Merge address-tied values and markers, then group partials |
| 3, 4 | Mark explicit and implied values |
| 5, 6 | Merge multiple entries and copies |
| 7, 8 | Process dominant copies and mark indirect-only inputs |
| 9, 10 | Merge adjacent values and merge by type |
| 11, 12 | Hide shadows and mark internal or redundant copies |

For globals and names call `s.map_globals(f,mut m)?`, then `s.name_vars(f,mut m)?`. Read `m.high(v)` after any graph change. Call `m.update(f,h)` and `m.update_cover(f,h)` before reading representatives or covers from `m.highs[h.to_u64()]`. The ordered instance list and the nodes' merge groups describe membership. Ignore removed symbols and empty highs. Symbols can refer to arrays created during recovery. Use `s.intern_arrays(mut types)?` for a translation from scope IDs to factory IDs before exporting them.

After external edits invalidate the affected highs with `m.invalidate(h)`. This dirties overlapping pieces and clears the intersection cache. Keep graph IDs stable. The merge actions create and remove copies directly in the graph.

## Reproduction

Run from the repository root with the oracle objects already built.

```sh
python3 -I harness/lane.py dmerge test
python3 -I harness/dmerge_check.py --coverage --fixtures --self-test
```

The judge wraps the call to each action in Ghidra's action dispatcher. Each before-state is the input to an independent Blood replay. The after-state is compared in Python and never sent to the replay. High records include representatives, types, locks, merge groups, piece extents and ordered cover endpoints. Operation records retain creation order, time, PC, storage, edges and printing status, including gaps after deleted copies. Scope records include names, types, addresses, sizes, piece offsets and use ranges. Stack checks also compare mapping and alias flags and protected switch paths.

The default run uses 20,000 seeds across 34 families. Each seed checks one merge pipeline and three separate scope actions. To isolate a failure use `--first N --count 1 --stage STAGE`. Use `--fixtures --count 0` for real functions alone. The self-test changes a name representative, an explicit mark and an input edge in three separate rows and keeps a fourth row unchanged.

With `--coverage`, Clang instruments Ghidra's merge.cc. The two counts per source expression in `build/lanes/dmerge/branches.tsv` include native setup actions for generated symbol comparisons. The 47 Blood event totals in `build/lanes/dmerge/events.tsv` count only the actions replayed in Blood. Zero counts identify untested paths. Re-running with coverage replaces both reports.

## Measured on Ghidra 12.0.3

The coverage run matched 80,000 generated comparisons and 3,251 independent action replays from 158 fixture functions. The latter included 941 stack recoveries and 165 invocations of each of the other 14 actions, including nested decompilations. The three deliberate corruptions were reported at rows 0, 1 and 2 only.

Clang recorded both outcomes for 236 expressions, one outcome for 82 and neither for 25. This covers 554 of 686 outcomes. Blood recorded 5,044 trim allocations, 4,176 input trims, one output trim, 588 snipped interference reads, 1,197 eliminated copies and 588 redundant copies. Two counters stayed at zero. No forced indirect merged immediately after interference snipping, and no unused copy was suppressed by a shadow. The full fixture replay starts each action from captured state. It does not establish end-to-end parity for earlier passes.
