# Function edits from coreaction.cc and blockaction.cc

Keep one `dact.State {}` per `dcore.Funcdata`. Each call corresponds to one
C++ `apply`. The result counts changes within this application. Repeat
`action_do_nothing` until it returns zero. All block edits use stable handles
during the pass and publish the reordered, compact block IDs afterward.
Operation IDs and varnode IDs remain stable.

| Call | Additional input |
|---|---|
| `action_redund_branch(mut f, mut state)?` | Switch and entry flags |
| `action_do_nothing(mut f, mut state)?` | Switch flags, predecessor slot order |
| `action_conditional_const(mut f, state)?` | Immediate dominators and `state.use_phi` |
| `action_lane_divide(mut f, mut state)` | Lane records, type locks and byte order |
| `action_determined_branch(mut f, mut state)?` | Branch boolean flip |
| `action_return_split(mut f, mut state)?` | Call `state.collect_gotos(tree, f.blocks.len())?` after collapse |
| `action_node_join(mut f, mut state)?` | Varnode creation order |
| `action_stop(mut f, mut state)` | Sets `state.complete` and reclaims dead operations. Returns unit |

A question mark indicates a possible `dblocks.Error`. Pass block flags in
`state.flags` in basic block order. With no flags, the entry comes from
`f.entry_block` and indirect branches imply switches. After a structural
edit, discard cached structure and rebuild heritage frontiers when
`state.invalidate_structure` is set. Clear that bit after handling it.
`state.unreachable` reports multiple roots after the last structural edit.
Use `dcore.action_unreachable(mut f)` for removal and refresh block flags
and structure after an external graph edit. Enable `use_phi` when there is
no stack space or stack heritage has completed at least one pass.

Populate `state.lanes` in lane access map order. Each `dact.Lane` has
`space`, `offset`, `size` and `mask`. Bit n means an n-byte lane is allowed.
Set `state.pointer_size` in bytes and `f.big` from the architecture.
`state.locked` is indexed by varnode ID and distinguishes primitive and
structure locks from array locks. Missing entries protect type-locked nodes.
The action consumes the lane records. Replaying an existing graph requires
the next operation ID, next unique offset, and original descendant order.

## Comparison

Run `python3 -I harness/dact_check.py --build` from the repository root.
Use `--action condconst` to select one pass. The judge observes Ghidra
immediately around each application. The runner compares both the initial
and final graph and verifies bank order, definitions and read links.
The comparison includes ordered predecessor and successor lists, ranges,
dominators, block flags, instruction offsets, operation times and opcodes,
branch polarity, halt and creation flags, output and input storage,
defining operations, selected varnode properties and unused inputs.
Stop also compares the dead operation inventory and completion flag.
The generated minimum counts distinct inputs with a graph edit, excluding
counter changes and the completion flag alone. Three corruptions are checked
per action. The fixture run checks the exact debug step and function counts
against `docs/run/passes.json`. Additional changes without debug output and
unchanged node join applications are replayed too.

The caller owns warning text, data type annotations, jump table records and
the structured tree. The return split judge supplies the ancestor goto
destinations from that tree. Split storage uses the function byte order.
The checks do not establish mixed-endian address spaces or join-space
renormalization. No fixture triggers a node join. Stop changes bookkeeping
and dead operations without emitting a debug step.

## Multiple roots after a branch edit

A conditional with edges to both a middle block and an exit, plus an edge
from the middle to the exit, can become two independent roots feeding the
exit when the edge to the middle is removed. The reduced predecessor table
is `[[], [], [0, 1]]`. For this graph `dblocks.calc_forward_dominator` sets
the exit's immediate dominator to NIL. Ghidra 12.0.3 sets it to block zero
because `createVirtualRoot` leaves its index at zero and the intersection
uses that index to look up a real block. The action reset maps a non-root
with NIL dominator to the first real block in this case. The regression
runs in `python3 -I harness/lane.py dact test`. The generated determined
branch cases include the original three-block graph and compare the exit
dominator before and after the edge removal.
