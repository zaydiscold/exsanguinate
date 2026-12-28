# Structured C output

Use `Dep { name: "dprint", caps: [.Fs, .Env, .Stdio] }`. The in-memory entry
point is `dprint.doc_function(f: PrintInput) -> str fails { PrintError }`.
It owns no global state. The returned text includes the leading and trailing
newlines. Defaults match Ghidra 12.0.3's structured `print C` at 100 columns.
Set `decimal` for decimal integers, `cpp_comments` for line comments and
`null_token` for named null pointers. Other flags control in-place operators,
implied extension casts and cast suppression. An unplaced comment list adds
a separate header group. For flat output set `flat` and supply a basic
graph with jump targets in place of the structured root.

Use `doc_single_global(f, sym)` or `doc_all_globals(f, symbols)` for global
declarations. Supply global entries in depth-first scope order, excluding
function scopes. `doc_type_definitions(f, order)` takes non-core struct and
enum type indices in dependency order.

## Input contract

Construct one `PrintInput` per function. See `input.blood` for the fields.
References into blocks, ops, types and strings are zero-based u32 indices.
`dprint.NIL` means absent. Use stable IDs for varnodes and high variables.
Sizes, field offsets, strides and symbol offsets count bytes. Values and
addresses are u64. This is a trusted graph. Supply valid indices, p-code
arities, an acyclic block tree and terminating implied expressions.

* Supply the display name, resolution scope, return type, printed calling
  convention or empty string, parameter symbols in prototype order, variadic
  flag, integer and long widths and byte order. Namespace lists run from the
  innermost scope outward and contain only scopes needed for resolution.
  A parameter without a backing symbol has an empty name and a valid type.
* Append local symbols in scope traversal order, static entries before
  dynamic entries. Exclusion bits are 1 for a piece, 2 for a categorized
  symbol, 4 for a function, 8 for a label and 16 for a repeated mapping.
  Display names include any input, unaffected register or extra output prefix.
* A Type uses dtypes.Meta and dtypes.TypeField. The component is the pointed-to
  type, array element or function return type. Preserve typedef links,
  alignment stride, addressable word size, field order and code parameters.
  Flag bits are 1 for character, 2 for resolution required and 4 for opaque
  string. Bit 8 marks an enum. Supply enumerators in ascending numeric
  order. Partial enums use the parent values, parent byte width in enum_size
  and bit offset in enum_shift. A formal relative pointer has pointer
  metatype and the applicable PTRSUB carries its parent and displacement.
* Each Operation carries a dcore opcode, basic parent, output and ordered
  inputs. An absent output has NIL id. Flags are 1 for hidden, 2 for boolean
  flip, 4 for special printing, 8 for special evaluation, 16 for call,
  32 for marker and 64 for true fallthrough. Supply call target and raw
  address, user operation display and name, return halt kind, pool tag
  plus one, PTRSUB space and address or
  resolved field, and SUBPIECE field when applicable.
* Each Value describes one use or definition. Give its definition op, high
  variable ID, read-facing or definition-facing type, raw high type, symbol
  and entry type, size, offset and any resolved field index. Flag bits are
  1 constant, 2 implied, 4 explicit, 8 annotation, 16 unsigned suffix,
  32 long suffix, 64 implied field, 128 address tied and 256 persistent.
  Unmerged symbols use the mapping position or NIL minus one for an unknown
  position. For unnamed values supply the address space and raw location.
  For annotations supply the register name or space and address width.
* Use display formats 0 natural, 1 hexadecimal, 2 decimal, 3 octal, 4 binary,
  5 character. Supply a locked equate value when available. Resolve
  character pointers against read-only storage
  and place UTF-8 data and truncation status in strings. Use NIL for a failed
  lookup. Resolve code pointers to function display names.
* Block 0 is the structured graph. Kind numbers 1 through 12 mean basic,
  graph, copy, goto, multi-goto, list, condition, if, while-do, do-while,
  switch and infinite. Preserve child order, front leaf, last op, label and
  edge facts. A copy's first child is the original basic block. Goto kinds
  are 1 goto, 2 break and 4 continue. Supply header comments in display order.
  For each basic block, group comment text by op with one final group for
  trailing comments. Empty comment vectors are valid.

## Structuring and loop passes

For an unsorted switch call `dprint.order_cases(mut tree, id, labels)?`
once before dblocks scope breaking. Labels use the original dispatch slots.
Then call `b.switch_cases(tree, id, block_ids, labels, type_id)?` with a map
from graph IDs to printer indices. An already ordered snapshot supplies
cases directly.

Visit while-do blocks in postorder with `f.final_transform(id)` before
merging. Keep basic pred and succ order, op lists, value storage space and
offsets. Carry the loop_def, iterate and initialize references across merging,
remapping by stable operation time if needed. Update explicit marks, high
IDs, hidden flags and inserted ops. Visit again with `f.finalize_printing(id)`.
Both passes can reorder basic ops. The second marks recovered statements
hidden in their original blocks. Already finalized input goes straight to
doc_function. The local motion helpers are `is_moveable` and
`move_respecting_cover`.

## Reproduction

Run `python3 -I harness/dprint_check.py --fixtures` for all fixture functions,
or use `--flat` to check the flat fixture output. Omit both flags to compile
ten groups of 500 functions. Use `--arch arm`
or another listed architecture to isolate a pair of optimization levels.
The full check needs the local oracle objects, the installed Ghidra tree,
the LLVM tools, cglm 0.9.6, raymath from raylib 5.5 and musl 1.2.5 headers
in the benchmark source cache. Run `python3 -I harness/lane.py dprint test`
for focused tests.

The compiled groups use x86-64, arm64, ARMv7, MIPS and PowerPC at O0 and O2.
Each group samples linked functions in the order of a digest of platform,
optimization and name. Counts are compiled instances across configurations.
The report also counts distinct names. All targets use
`-fno-stack-protector` because the console has no import metadata to identify
non-returning stack-check stubs. Use `--max-bytes 2048` to restrict the
sample to functions spanning at most 2 KiB, measured to the next symbol or
the end of text. The default has no size limit. With `--jobs 1` the run
leaves a shared Ghidra slot for other work.

If a compiled batch times out the harness keeps completed results, then
retries the interrupted function in the stock console alone. It reports
each stock timeout or decompiler failure separately and advances through
the same permutation to obtain the requested number of C comparisons.
Printer errors and C mismatches always fail the check.

The judge adds snapshot and loop-state commands to Ghidra's console. It
dumps state before the stock print command. Only the state goes to Blood.
The console side supplies lookup results, ordered comment groups and final
structured blocks. Fixture loop decisions are also tested independently at
the two action boundaries. The comparison includes every C byte, with
three deliberate changes checked separately. Coverage lists count opcode
dispatch and selected printing branches on actual comparisons. The test
adapter's wire IDs use zero for absent and index plus one otherwise.
`decode` is specific to this adapter. Production callers construct the
input directly.

## Comparison record

The unrestricted run used `python3 -I harness/dprint_check.py --jobs 1`.
The final bounded rerun added `--max-bytes 2048`. Both matched 158 of 158
fixture functions and all 500 functions in each cell below. They sampled
913 and 911 distinct source names respectively. The two runs overlap.

| Architecture | O0 exact | O2 exact |
| --- | ---: | ---: |
| x86-64 | 500/500 | 500/500 |
| arm64 | 500/500 | 500/500 |
| ARMv7 | 500/500 | 500/500 |
| MIPS big-endian | 500/500 | 500/500 |
| PowerPC big-endian | 500/500 | 500/500 |

The unrestricted run needed six replacements. The standalone console hit
its eight-second timeout on ARMv7 O0 glmc_spinned and glmc_mat4_mulN and
MIPS O0 glmc_perlin_vec4. It reported Duplicate VariablePiece on ARMv7 O0
glmc_perlin_vec3 and glmc_unproject and ARMv7 O2 glmc_perlin_vec4. The
bounded rerun needed zero replacements. No C differences were observed.

The flat run used `python3 -I harness/dprint_check.py --jobs 1 --flat`
and matched all 158 fixtures. All 19 while-loop decisions matched, including
13 recovered for-loops. The comparator caught exactly the three planted
changes to leading whitespace, punctuation and the final newline.

Structured comparisons did not dispatch BRANCH, INT_SCARRY, INT_SBORROW,
BOOL_XOR, FLOAT_CEIL, FLOAT_FLOOR, FLOAT_ROUND, MULTIEQUAL, INDIRECT,
SEGMENTOP, CPOOLREF, NEW, INSERT, EXTRACT or POPCOUNT. Other unreached
instrumented branches were infinite loops, nested prototype types, equates
and constructors. The focused tests exercise these four and the uncommon
expression handlers separately. Straight branches and hidden SSA markers
normally disappear before expression emission. The corpus verifies printing
from the Ghidra state boundary. Native inference and variable merging remain
separate integration work.
