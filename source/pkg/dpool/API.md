# Applying Ghidra's decompile action groups

The schedule takes the same mutable function across passes. Keep its state,
the language and the image engine alive until analysis finishes. All addresses
are byte offsets. Call indices follow the sorted `f.calls` vector.

## Running the comparison

From the repository root, after building the Ghidra oracle objects, run

```sh
python3 -I harness/rule_check.py --raw --through condconst --build
python3 -I harness/rule_check.py --through heritage2
python3 -I harness/rule_check.py --through beforepool2
python3 -I harness/rule_check.py --pool --through condconst
python3 -I harness/lane.py dpool test
python3 -I harness/lane.py dpool lint
```

A pipeline stop defaults to raw mode. Supply fixture filenames or function
names to select a subset. With no pipeline option the command keeps the
single-rule generator interface in `drules/API.md`.

Raw mode gives Blood the fixture image, entry point, language, processor
and compiler specifications, context and declarations. Blood lifts the bytes
with SLEIGH. Ghidra runs separately to produce the expected trace. It never
sends a graph, masks, call state or allocation counters to the raw driver.
The Python input adapter currently uses `dcore_check.prepare`.

Use `--pool` to isolate a discrepancy after the first dead-code pass.
This diagnostic mode gives Blood the active rule names and a graph
serialized by Ghidra at the first entrance to oppool1. The graph includes
sparse sequence times, allocation counters, storage identities, ordered
def-use edges, masks, call state and block order. It has no image engine
and stops at or before the first condconst.

## Production API

- `universal()` gives the 134 built-in classes in the first pool in
  `ActionDatabase::universalAction` order. `lookup(name)` resolves across
  drules, drulesb, dflow and dinfer. `oppool1(names, lookup)` accepts an
  ordered subsequence. `oppool2(lookup)` contains the five active pointer
  and memory rules. Both pools repeat after changes.
- `Schedule.new(names, lookup)` returns a schedule or the first missing or
  out-of-order name. Use a fresh instance for each function.
- `schedule.start(mut f, l, move arch)?` starts with a function after the
  first varnode properties action, prepares call trials and runs through
  the first nonzero-mask calculation. `schedule.prepare(mut f, move arch)?`
  accepts a function already past dead-code removal for the first pool.
- `schedule.run(mut f)?` applies both pools and the intervening and
  following actions. Its return value sums the changes across stackstall
  repetitions, later actions and oppool2. The default stopping point is
  the end of the mainloop body. Statistics accumulate in `first` and
  `second`. For a partial run set `through` to the zero-based position
  in the first 16 entries of `STOPS` in the harness. Positions 0 through
  5 stop within the initial stackstall sweep. Position 6 finishes all its
  repetitions.
- `schedule.state` owns call specs, the current prototype, stack solver,
  spacebase bindings, architecture, target prototypes, call overrides,
  local restrictions, switch defaults, control-flow flags and structured
  tree. Preserve this object across iterations. `State.structure`,
  `State.normalize_branches` and `State.prefer_complement` apply the
  block transformations and their pending edits to the same graph.
- `State.properties(mut f, engine)?` and `State.heritage(mut f, l)?`
  resume at the next iteration. Reuse the original function with its
  location and delay history. Action errors propagate as
  `drules.Unsupported`. Typed passes must supply type state before using
  the post-recovery callbacks.

## Trace contract

Set `schedule.trace = true` to verify graph invariants and collect the
events from the last run. Each event is separated by a vertical bar.
`I` is the initial graph. `A` names the class, sequence time and return
count of each successful rule. `Z` gives the total count, tests and
changed sweeps of a pool. `N` carries test and change counts in registration
order. `L` identifies a leaf and its change count, `G` a completed group
and `P` a pool transition. Deindirect and stack pointer flow also compare
the restart request, call target addresses and effective stack deltas.
`U` indicates the rule or action that could not run.

Graphs include ordered block successors and every operation in block
order with its PC, sequence time, opcode, collapse and branch flags,
output and ordered inputs. A node records its space, kind, size, offset,
defining sequence time and auto-live status. References to other operations
and calls use stable sequence times and call indices. This comparison
checks the effects of the transforms on p-code. It does not compare
every internal symbol or type annotation.

For later passes the C++ judge resumes a fresh copy of Ghidra's actual
decompile action from its first oppool1 breakpoint. B0 through B5 record
the next mainloop body after varnode properties, heritage, direct writes,
active parameters, dead-code elimination and the pre-pool preparation.
These stops exercise the real loop decisions. The first differing event,
token and surrounding operands are reported even if a later rewrite would
erase the difference.

`fullloop.blood` runs the outer loop: likely trash, empty blocks, switch labels, return splitting,
unjustified parameters, the start of type recovery and call returns, then more laps of the main loop
until nothing changes. `pointerproto.blood` gives a prototype reached through a function pointer its
storage. It refuses a union passed by value there, because that needs a common layout of the union's
fields and no fixture reaches it.
