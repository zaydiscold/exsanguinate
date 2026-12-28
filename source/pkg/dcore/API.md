# Function state from funcdata.hh, varnode.hh, op.hh and block.hh

Use `Dep { name: "dcore", caps: [.Fs, .Env, .Stdio] }` as in drules. All IDs, sizes and slots are u32. NIL is
`sleigh.NIL`. Addresses and values are u64 byte offsets. Opcodes are u8, named
`dcore.CPUI_INT_ADD` etc. Main flags use `VN_` and `OP_`, additional flags use
`VA_` and `OA_` followed by the Ghidra spelling in uppercase.

## Stable interface for rules

* `let f = dcore.Funcdata.new(entry, code_space, unique_space)`
* `f.ops[id.to_u64()]` is a copyable PcodeOp with code, seq.pc, seq.time,
  seq.order, flags, addl, out, n_ins, parent, prev, next, bank_next, code_next.
  Use `f.input(op, slot)`, `f.get_slot(op, vn)` for reads. NIL for absent.
* `f.vars[id.to_u64()]` is a copyable Varnode with space, offset, size, def,
  flags, addl, nzmask, consume, first_use, last_use and gone. Methods
  `is_constant()`, `is_free()`, `is_written()`, `is_input()`, `has_no_descend()`.
  `f.lone_descend(vn)` returns an op ID or NIL. Walk use IDs from first_use via
  `f.uses[i.to_u64()].next`, reading .op. Each input has its own use.
  `f.descendants(vn)` makes a snapshot of op IDs for mutating traversals.
* `f.blocks[b.to_u64()]` holds first, last (op IDs), pred, succ (vectors of
  block IDs), index, start, stop and idom. Walk .next from first to NIL.
  `f.alive.first`, `f.dead.first` use bank_next, `f.by_code[code.to_u64()].first`
  uses code_next. `f.location_order()` and `f.definition_order()` are snapshots.
* Constructors returning IDs are `f.new_op(n_ins, pc)`, `f.new_constant(size, value)`,
  `f.new_varnode(size, space, offset)`, `f.new_unique(size)`,
  `f.new_unique_out(size, op)`, `f.new_varnode_out(size, space, offset, op)`,
  `f.new_block(start, stop)` and `f.set_input_varnode(vn)`.
* Edits return unit. Use `f.op_set_opcode(op, code)`, `f.op_set_input(op, vn, slot)`,
  `f.op_set_output(op, vn)`, `f.op_unset_input(op, slot)`, `f.op_unset_output(op)`,
  `f.op_remove_input(op, slot)`, `f.op_insert_input(op, vn, slot)`,
  `f.op_swap_input(op, slot1, slot2)`, `f.total_replace(old, replacement)`,
  `f.op_insert_before(op, follow)`, `f.op_insert_after(op, previous)`,
  `f.op_insert_begin(op, block)`, `f.op_insert_end(op, block)`,
  `f.op_uninsert(op)`, `f.op_destroy(op)` and `f.add_edge(from, to)`.
  Replace live reads before destroying their definition. Only share input,
  written or spacebase nodes. Constants clone on reuse. IDs never recycle.

## Flow and the action sequence

Read the compiled SLA with `sleigh.Language.read(bytes.view_of())?`.
`dcore.follow_flow(language, move code, base, entry)?` returns a Funcdata for
one function at the end of ActionStart. The branch targets, block order,
predecessor slots and immediate dominators are ready at that point.
For analysis with external information, use the sequence below. The caller
owns the image, language, specification and names. The function owns all IDs.

```blood
let f = dcore.Funcdata.new(entry, l.code_space, l.unique_space)
let e = sleigh.Engine.new(l, move code, base)
dcore.action_start(mut f, l, mut e)?
dcore.action_constbase(mut f)
dcore.action_prototype_types(mut f, l.big)
dcore.action_varnode_props(mut f, l, e)
dcore.action_heritage(mut f, l)?
dcore.action_direct_write(mut f, l.big, true)
dcore.action_active_param(mut f, l.big)
dcore.action_return_recovery(mut f, l.big)
dcore.action_dead_code(mut f, l)
```

* Set engine context with `e.set_default` and `e.set_region`. Supply
  `f.symbols`, `f.fixups`, `f.call_returns`, `f.tracked`, `f.readonly`,
  `f.stack_pointer`, `f.return_address`, `f.extra_pop`, `f.effects` and
  register joins with `f.register_join(move pieces, size, primitive)?` before ActionStart.
  Pieces run from most to least significant. A one-piece record extends or
  truncates a floating-point register to the logical size. The engine and code base use byte addresses.
* `action_start` also calls `action_unreachable`. Repeat the latter after
  a branch edit that can strand blocks. It removes the corresponding phi
  inputs, renumbers blocks in reverse postorder and rebuilds dominators.
  Block IDs can change at that point. Varnode and operation IDs are stable.
* The direct-write arguments specify byte order and whether to propagate
  through call INDIRECTs. `f.realistic_trial(op, slot, allow_conditional)`
  runs the ancestry test without editing the call. Use
  `f.trial_movement(op, slot, allow_conditional)` for the full movement
  classification plus indirect creation and conditional execution flags. The driver implements
  the trial decisions used at the first dead-code stop. A pipeline with
  complete call recovery can use its own active parameter and return actions.
* `f.print_raw(l, mut out)` appends to a `std.bytes.Bytes`. The first dump
  is after varnode properties, the next after heritage and the last after
  dead code. `action_nonzero_mask(mut f)` propagates NZ masks through
  the graph and iterates over back edges. It runs later in Ghidra's main loop.

## Storage and edits

Operation inputs share one flat arena with one start index per operation.
The bank and opcode lists are doubly linked through the operations.
`f.op_set_all_input(op, values)` unlinks all old slots before adding the new
ones. `f.op_dead_and_gone(op)` removes one dead operation from both lists.
`f.destroy_dead()` reclaims the whole dead list. Neither operation recycles IDs.
Use `f.verify()?` to check the lists, block order, definitions and individual
read edges including duplicates.

`seq.time` identifies an operation at its instruction address. It never
changes on insertion. `seq.order` orders the operations in a block and can
change when a gap fills. At bounds 3 and 5, the separate integer divisions in
Ghidra 12.0.3 block.cc line 2283 yield 3 again. Here insertion renumbers the
block if that would reuse the preceding order. The midpoint test exercises
this case. The raw printer and comparison keep the original sequence times.

## Repeated heritage and covers

* `f.heritage_pass` counts completed passes. `f.heritage_pass_of(space, offset)`
  returns the first pass covering that byte, or NIL. `f.is_heritaged(vn)`
  uses the same range map. Locations in `f.heritage_ranges` are sorted by
  space and offset. A new read can revisit an old interval. A widened
  interval can turn an old marker into a SUBPIECE.
  `f.num_heritage_passes(l, space)?` subtracts the space delay and may be
  negative. `f.clear_heritage()` resets the pass, ranges and guard tracking.
  It leaves existing operations in place.
* `f.set_deadcode_delay(space, delay)` sets an override. The test
  `f.dead_removal_allowed_seen(space)` also records a successful removal.
  A read discovered after dead removal can set `f.restart_pending`.
  `f.deadcode_overrides` holds the delays for the next restart. These take
  effect when the first heritage pass initializes the next run.
* Set `f.calls[k].stack_offset` to the resolved offset in the caller frame.
  `f.load_guards` and `f.store_guards` describe indexed stack accesses.
  For stack parameter trials, supply the callee's `stack_input` area,
  `stack_align` and `input_active` on each CallSpec. `effects_index` selects
  an entry of `f.call_effects`. A value of NIL uses `f.effects`.
  `f.storage_properties` accepts storage ranges and their scope flags. Exact
  matches take priority. An interior piece does not inherit a type lock.
  Loads create temporary sinks during renaming. The pass propagates address
  forces back to real definitions before removing those sinks.
  `f.store_guard(op)` returns a copy of the matching guard. To supply bounds
  from a value set, pass a `GuardRange` and the space's maximum offset to
  `guard.establish_range` and then `guard.finalize_range`. The range's
  `end` is exclusive. The guard's `maximum` is inclusive.
* `f.cover(vn)` builds a sparse live range in block order. Rebuild it after
  edits. `cover.get(block)` returns a CoverBlock. Endpoints are op IDs or
  COVER_BEGIN, COVER_INPUT and COVER_END. The index of a MULTIEQUAL is zero.
  An INDIRECT shares its target's index. A start after a stop wraps around
  a loop. `cover.intersect(f, other)` returns 0 for disjoint, 1 for a common
  boundary and 2 for an interval. `intersect_list`, `intersect_by_block`,
  `contain`, `contain_varnode_def`, `merge` and `rebuild` use the same order.
  For repeated queries over a group of operations, fill `PcodeOpSet.ops`,
  call `finalize(f)`, then use `cover.intersect_set(f, set, affects)`.

## Value sets, preferred splits and injections

* `ValueSetSolver.establish(f, sinks, reads, stack, indirect_copy)` accepts
  varnode IDs for sinks, op IDs for reads, and the stack input ID or NIL.
  Run `solver.solve(f, 10000, Widener.None)`, then, for unresolved guards,
  `solver.solve(f, 10000, Widener.Full)` on the same solver. The second solve
  keeps the ranges and resets iteration counts. `solver.read(f, op)` returns
  a ValueSet with the read's path constraints. `solver.values[vn.to_u64()]`
  gives the defining range. Rebuild the solver after a graph edit.
  Heritage runs both stages as needed for newly discovered stack guards.
* Add `PreferSplitRecord { loc: reg, split_offset: reg.size / 2 }` entries
  to `f.preferred_splits` before the first pass for registers with an
  in-half split preference. Heritage splits eligible reads and writes before
  SSA and follows the resulting temporary copies after renaming.
* `f.injections` holds compiled `InjectPayload` records. Set `userop` for
  CALLOTHER and use the user operation index as the key. A call fixup uses
  the callee address. `input_sizes` excludes the user operation index. A
  zero size allows any width and `output_size = .None` requires no output.
  Each `InjectOp` contains the opcode, optional output and ordered input
  operands. `InjectBinding.Fixed` uses the supplied location. `.Input` uses
  a zero-based parameter slot and `.Output` uses the original output.
  `.Base` supplies inst_start and inst_next. `.Target` supplies inst_dest.
  These last two bindings replace the offset in the supplied location.
  `incidental_copy` applies only to COPY operations. `paramshift` is carried
  by the final injected call. `f.indirect_overrides` maps call PCs to direct
  destinations. ActionStart processes these records before building blocks,
  drops replaced calls, and runs `f.sort_call_specs()` after ordering blocks.
  The older `f.fixups` interface uses the same injection path.
* The fixture driver exposes `read_case(args)?` with fields `f`, `l` and `e`
  after the raw stop. Call `first_deadcode(mut f, l)?` or call
  `action_heritage(mut f, l)?` followed by `finish_first(mut f, l)` to
  inspect trial locations between them.

## Reproduction and limits

```sh
python3 -I harness/lane.py dcore check
python3 -I harness/lane.py dcore test
python3 -I harness/lane.py dcore lint
python3 -I harness/lane.py dcore run dcore.main build/lanes/dcore/dump
python3 -I harness/dcore_check.py --quiet --stage all --exercise
python3 -I harness/dcore_replay.py --suite later --jobs 1
python3 -I harness/dcore_replay.py --suite revisit --no-fixtures
python3 -I harness/dcore_replay.py --suite guards --no-fixtures
python3 -I harness/dcore_replay.py --suite splits --no-fixtures
python3 -I harness/dcore_replay.py --suite splits-be --no-fixtures
python3 -I harness/dcore_replay.py --suite inject --no-fixtures
```

The harness reads image chunks, script directives and the selected processor
and compiler specifications. Its declaration reader handles the fixture
subset. Full parameter assignment belongs to dproto. The reference is the
installed decompiler through oracle.py. The comparison uses every output
line, including sequence numbers, tabs and trailing blank lines.
`--show` prints the Blood dump. `--exercise` checks the banks and edges at
each stop and after two further mask and heritage cycles. It changes one
sequence number, removes the last line and adds an empty line in separate
copies of each exact dump. Each change must be detected at its original line.

The three first stops each match 158 of 158 functions. The replay comparison
captures each later action's input independently and checks the resulting
state against the original action. It covers block edges and dominators,
op order and flags, operands, definitions and use order, unused varnodes,
nonzero and consumption masks, alive order, stack placeholders, heritage
ranges, delays, restarts and indexed guards. Pointer-valued operands use the
referenced op time or address space index. An unused pointer without a live
referent is represented by NIL. The comparison excludes diagnostic text,
allocator addresses and type objects owned by other packages.

| Action | Fixture calls matched | Generated calls matched |
| --- | ---: | ---: |
| Later heritage | 766 | 2,400 second passes and 2,400 third passes |
| Later dead code | 1,215 | 2,400 after each of those passes |
| Initial value sets | 7 | 10,200 |
| Full value sets | 1 | 8,160 |
| Preferred splits | 4 unchanged | 7,280 per byte order |
| Additional splits | 4 unchanged | 2,080 changes per byte order |
| User operation injection | 5 | 3,500 |
| Call fixup | 3 | 3,500 |

The third-pass cases introduce a new stack read after dead removal. All
2,400 request a restart. The guard cases compare 10,200 heritage outputs,
every intermediate value set and each constrained read. Exactly 2,040
full solves reach the widening threshold. The only full fixture solve reads
a store. No fixture changes a preferred split or shifts an injected call's
parameters. Generated injections shift 2,100 calls. Each exercised comparison
checks two altered fields and one truncated result. Unchanged split calls
do not count toward the generated minimum.

The injection comparison obtains templates from compiled SLEIGH snippets
with symbolic operands, then compares binding, replacement, flags, raw order,
call records and target updates with FlowInfo. The public interface starts
at compiled payloads. The fixture declaration reader recognizes the simple
copy and indirect-call snippets used there. It does not compile arbitrary
SLEIGH text or dynamic injection scripts. General jump-table recovery belongs
to dcall. An unresolved flow target returns a typed Unsupported error.
