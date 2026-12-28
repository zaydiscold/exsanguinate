# Types on p-code

Use one `dinfer.Types.new(move factory)` per `dcore.Funcdata`. Type ids belong to that `dtypes.TypeFactory`. Varnode ids and operation ids belong to the function. `dcore.NIL` means no id. All offsets in symbol records are byte offsets.

## Preparing a function

- Call `t.sync(f)` after graph creation. The vectors `current` and `temp` are indexed by varnode id. New entries start as unknown of the varnode width. Seed known types in `current`. Set `dcore.VN_TYPELOCK` on the varnode to lock one. Load type recommendations from the scope before inference.
- Use `t.configure_spaces(f, arch)` with a `dproto.Architecture` after spacebase inputs exist. It imports word widths, address sizes, truncation and backing spaces. Stack storage uses `dcore.STACK_SPACE`. Set the data organization on the factory and `f.big` to match. Set `f.funcptr_align` to the processor's count of unused low function pointer bits.
- Supply `symbols[vn] = (type_id, offset)` for pieces of locked symbols, `return_type` and `return_locked` for the prototype, and `calls[op]` for locked call types. Use NIL for an unconstrained parameter or result. Ordinary inputs start at slot 1. A user operation supplies its local types starting at slot 0. The call recovery maps track active and locked inputs and active outputs.
- Fill `pool_types` for constant pool results, `segments` for architecture-specific segment evaluators and `readonly_strings` for confirmed string locations. Use `high[vn]` for merged high-variable types. `resolutions` maps a facing edge to its selected type, keyed by the op id in the upper 32 bits and slot plus one in the lower 32 bits. The local union scorer walks definitions and uses for up to six levels.

## Action order

Set `t.started = false` before type recovery and true at its start. `t.infer(mut f)` runs one pass in location and descendant order. Its boolean reports whether write-back changed a type. The driver should schedule the next action normally. The seventh changing pass is the last. Another attempt sets `exceeded`. `t.set_casts(mut f)` runs after merging and marking implied variables. It returns the action change count and records pointer diagnostics in `pointer_warnings`.

`t.local(f, op, slot)`, `t.propagate_type(f, op, src, dst, type_id)`, `t.input_cast(f, op, slot)` and `t.output_token(f, op)` implement the opcode queries. Signed slot -1 is the output. Direct propagation uses the temporary vector for neighboring types. `t.exact_piece` resolves a byte range to a field or partial type.

`t.rules_for(pool, opcode)` returns the relevant names in registration order for `.Main`, `.Pointer` or `.Cleanup`. Call `t.apply_rule(mut f, name, op)` once per application, respecting the enclosing pool's restart rules. It extends the side tables after the rewrite. Drain `unmapped` into the local scope for stores that remove a mapping. `dinfer.lookup` provides the pre-recovery callbacks and type-independent callbacks for the shared drules judge. It has no typed state, segment evaluator or truncation configuration. The commented RuleIndirectConcat is available by explicit name only.

## Checking the port

Run `python3 -I harness/dinfer_check.py --build --fixtures` from the repository root with the shared Ghidra oracle objects present. Use `--fixtures-only --reuse` to replay the last local capture. The driver accepts ordinary drules records, typed single applications prefixed with T and live inference snapshots prefixed with F.

The fixture comparison starts from Ghidra's graph at each invocation after scope recommendations. It compares every varnode in location order before the next action. It checks metatype, size, array elements, pointer word size, relative and partial offsets, parent types and the identities of structures, unions, enums and spacebases. It does not compare typedef spelling or function signature text. Each pass is independent of the previous replay. Generated functions also run eight consecutive calls on one graph.

The rule judge compares the change count, shared raw graph including storage spaces, type information, additional operation and varnode flags and return bytes consumed. Its corruption audit changes one count, one opcode and one pointer type. Ghidra 12.0.3 comments out RuleIndirectConcat and lacks Funcdata::splitVarnode. For that test alone the harness compiles the commented applyOp body with a local contiguous storage split. This separate result does not establish active pipeline coverage.
