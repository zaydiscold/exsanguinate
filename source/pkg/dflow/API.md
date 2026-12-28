# Whole-value passes

The implementation follows Ghidra 12.0.3. Operation and varnode IDs index the
same arenas used by `dcore.Funcdata`. Run heritage, nonzero-mask and consumed-bit
analysis first. Keep the opcode lists, predecessors, use lists and dominators
current across calls.

## Rule pool

Use `dflow.lookup(class_name)` to obtain a `drules.Rule` for any of the following
classes. The returned rule carries the opcode list in C++ order.

- `RuleSubvarZext`, `RuleSubvarSext`, `RuleSubvarSubpiece`, `RuleSubvarAnd`,
  `RuleSubvarCompZero` and `RuleSubvarShift`
- `RuleSplitFlow`, `RuleSubfloatConvert` and `RuleDumptyHumpLate`
- `RuleDoubleIn`, `RuleDoubleOut`, `RuleDoubleLoad` and `RuleDoubleStore`
- `RuleOrPredicate`

For a direct trace use `dflow.trace_subvariable(mut f, root, mask, options)`.
The root is a varnode ID. `TraceOptions` has three independent switches.
`aggressive` permits trimming even when consumption reaches outside the mask,
`sext` requires consistent sign extension and `allow_wide` permits logical
widths above 32 bits. The default options disable all three.

Preserve each call's recovered-input state, symbol lock and varargs flags,
active and locked outputs, the function's output lock and each varnode's
partial-structure and primitive-whole facts. A type-locked double-width
candidate with missing primitive-whole metadata can return `Unsupported.Types`.

## Conditional execution

Install `dflow.conditional_exe` as the `run` callback of a `drules.Action` of
kind `.Leaf`. One application scans until stable. The returned count is the
number of eliminated splits. Block IDs and dominators are rebuilt after each
removal. Discard any external block-index caches at that point.

## Typed operations

Use one `dflow.FlowTypes` per function. Its `types` field owns a
`dtypes.TypeFactory`. Supply the target data organization and byte order
(`big`), and bind the type IDs with `t.bind(vn, ty)`. Use `t.get(vn)` to read
an ID. An unbound varnode returns `dcore.NIL`. Set `arrays` and `structures`
to match the architecture's split options.

`dflow.typed_code(name)` returns the opcode to watch, or zero for an unknown
name. On that opcode call `t.apply(mut f, name, op)` and propagate any
`dtypes.TypeError`. A true result means one application. This interface keeps
the factory alive while a rule rewrites the graph.

| Opcode | Classes |
| --- | --- |
| COPY | RuleSplitCopy, RuleStringCopy |
| LOAD | RuleSplitLoad, RuleExpandLoad |
| STORE | RuleSplitStore, RuleStringStore |

For an address-tied array, record its space, byte address, element count and
character type ID in `t.regions` as a `StringRegion`. Pointer stores use the
bound pointer type. The generated STRINGDATA operation refers to a key in
`t.strings`. Each record keeps its original bytes and character width. Pass
these to the string manager when printing the function.

The typed tests cover flat arrays, structures, pointer arithmetic and
character buffers in RAM. Resolving union fields per read, nested symbol
paths, stack spacebase pointers and enforcing symbol identity on adjacent
pieces need additional symbol metadata. Hardware lane records are absent
from the function arena, so LaneDivide is outside this package.

## Differential check

Run from the repository root.

```sh
python3 -I harness/lane.py dflow check
python3 -I harness/lane.py dflow test
python3 -I harness/lane.py dflow lint
python3 -I harness/dflow_check.py --build
```

Pass one or more C++ class names to select a subset. The default run creates
3,600 distinct input records per target. It requires 2,000 or more firing
cases, at least one miss and exactly matching raw events and final state.
The control test changes an input kind, deletes an event and changes an
opcode. It must identify rows 2, 4 and 6 exactly.

The extended judge builds on the shared graph format. `D id kind unit count`
binds a variable to an unsigned scalar, array, structure, pointer to scalar,
pointer to structure, character or pointer to character (kinds 1 through 7).
`Y address count unit` declares a character array. `R size address` creates
a RAM input. Output flag bits 8 and 16 mark low and high pieces. Bit 32
places the output in RAM at the offset in the upper bits shifted right by
seven. Bit 64 forces its address. The C++ action adapter emits the complete
graph after the action and the final change count.
