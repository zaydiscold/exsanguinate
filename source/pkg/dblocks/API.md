# Block graphs from block.cc and blockaction.cc

The package owns the graph, loop forest and structured tree. The function owner
keeps operations, basic block address ranges, jump tables and type information.
Only the line-oriented comparison driver uses standard I/O.

## Flat graph

Use `dblocks.from_adjacency(pred, succ)?` for two `Vec<Vec<u32>>` tables in
basic block ID order. Each list keeps its own slot order. Repeated edges pair by
occurrence. To construct a graph incrementally, call `BlockGraph.new()`,
`g.add_block(index)` and `g.add_edge(from, to, label)`. The returned block handle
is a stable u32 arena ID. `dblocks.NIL` is the missing handle. A vector slot is
a u64. The false branch is successor 0 and the true branch is successor 1.
`g.check_edges()?` validates the endpoint and reverse slot of both halves.

Call `g.structure_loops()?` then `g.calc_forward_dominator()?` after editing
the graph. The first call clears edge labels, rebuilds the spanning forest and
classifies edges. Set switch defaults after this step. The second call uses
a virtual entry for back edges to the first block or multiple roots.
`g.order` holds IDs in reverse postorder. `g.blocks[id.to_u64()].index` is the
position in that order. Its `idom` field is an arena ID. Rebuild the index to
original ID map whenever the flat graph changes.

* `build_dom_tree()` and `dominance_frontier()` return rows of IDs, indexed by
  reverse postorder. The tree has an extra row for children of the virtual root.
* `build_dom_depth()` returns the depth vector and maximum. Real roots start
  at one. `dominates`, `common_dominator` and `restricted_by_conditional` use IDs.
* `build_dom_sub_tree` preserves the C++ scan's stopping test on the immediate
  dominator index. To traverse all descendants, walk the tree's child rows.
* `remove_block` leaves a dead arena slot. `remove_from_flow` and
  `remove_from_flow_split` disconnect the block but keep its slot and order.
  The function owner must adjust incoming operation operands when edges move.

## Structuring

For the console protocol use `dblocks.decode(bytes)?.structure()?.encode()`.
This copies a flat graph before running loop analysis, dominance and collapse.
The XML reader also accepts structured output. XML omits flags, dominance,
dispatch metadata, loop labels and operation state. A decoded tree is suitable
for inspection and re-encoding. Use the original flat graph to rerun analysis.

For the action pipeline, classify the flat graph first. Mark switch blocks
with `SWITCH_OUT` and call `set_default_switch` where applicable. More than two
outgoing edges automatically mark a switch during copying.

```blood
let tree = g.build_copy()
tree.collapse_all(mut hooks)?
let changes = tree.changes
```

Each copy's `original` is the source **index at copy time**. In the action
pipeline look it up through the saved `g.order`. In console mode it is the
input XML index. Contraction appends a parent and leaves its children in the
arena. `tree.order` then lists the top-level components. Follow `children`,
`parent`, `front_leaf`, `exit_leaf` and `targets` by handle. `Kind` selects
the block class. For an if-else, children are condition, true arm, false arm.
For switches, `cases` stores the original dispatch slot, default, exit status,
case block, basic copy, goto type and fallthrough chain. The chain is an index
in the initial case order. `order_cases` consumes it before sorting.

## Conditions and operation ownership

Implement `dblocks.Conditions` on a function-side adapter. The adapter can hold
the function and the saved index map. The graph never borrows an operation.

* `is_complex(original)` implements BlockBasic's statement and implied-reference
  test. It controls short-circuit merging and overflow syntax on while loops.
  `PlainConditions` returns true, as FlowBlock does for console XML.
* `negate_condition(original)` toggles the original conditional branch's
  boolean-flip and fallthrough-true flags and swaps its original outgoing
  edges, including reverse slots. Return true if operation state changed.
  The structurer swaps its own outer edges and counts the change once per
  requested inversion. Compound conditions recurse into both operands.
* `flip_in_place_test(original, mut ops)` checks the final conditional branch
  and appends candidate operation IDs. Return 0 for a preferred complement,
  1 for legal but not preferred, or 2 for unavailable. Keep the test free of
  edits. If either operand rejects a compound flip, discard the whole list.
* `flip_in_place_execute(original)` toggles fallthrough and updates original
  branch order. `apply_flips(ops)` applies the collected operation rewrites.
  `normalize_branches` runs on the flat graph, applies rewrites first and swaps
  that graph's slots itself. Avoid swapping the same storage twice.
  `prefer_complement` runs on the copy tree, flips leaves first, applies the
  list once, then exchanges the two clauses. Clear dead operations in the owner
  after each action as in ActionNormalizeBranches and ActionPreferComplement.
* `tree.final_transform(mut hooks)` visits non-overflow while loops after
  their children. `final_transform(tree, block)` receives the loop handle.
  The owner checks whether for-loop analysis is enabled, locates the head
  conditional and tail, tests induction variable, initializer and iterator
  candidates, and stores the result keyed by that handle.

Before printing, arrange the top-level components in final order, using the
owner's return information. Call `order_cases` per switch with a map from
original case index to first jump-table label. Then call
`scope_break(NIL, NIL)`, `mark_unstructured()` and `mark_label_bump_up()`.
Goto type 1 prints a goto and 2 denotes a break. The console stops immediately
after collapse. It does not exercise the operation adapter or printing passes.

## Reproduction

From the repository root, with the console and its processor tree built, run

```sh
python3 -I harness/lane.py dblocks test
python3 -I harness/lane.py dblocks check
python3 -I harness/lane.py dblocks lint
python3 -I harness/lane.py dblocks run dblocks.main build/lanes/dblocks/structure
python3 -I harness/dblocks_check.py --count 20500 --stress --fixtures --large
```

Use `--start N --count 1` to replay generated case N with the same seed.
The harness compares XML after stripping inter-tag indentation. It preserves
header order, child order, attributes, targets, incoming edges and reverse
slots. It checks three deliberate corruptions separately. A console failure
to collapse must match `Error.NoCollapse` and never counts as a matching tree.
The fixture reader combines incoming lists from `graph controlflow` with
conditional slots from `print raw` and indirect destinations from saved jump
tables. A mismatch in degrees or destination identity stops extraction.

The large batch uses straight lines, diamonds and loops at 1,024 and 2,048
blocks. Both process measurements include startup and XML handling. The
console loads a fixture and reads and writes individual files. The Blood
driver reads a batch on standard input and writes compact XML on standard
output. These are whole-process counters, not isolated collapse timings.
