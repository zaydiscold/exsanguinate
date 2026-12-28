# Function state from funcdata.hh, varnode.hh, op.hh and block.hh

Use `Dep { name: "dcore", caps: [] }`. All IDs, sizes and slots are u32. NIL is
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
