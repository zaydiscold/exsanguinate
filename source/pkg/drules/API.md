# Single-rule judge and ActionPool

The judge links the local Ghidra 12.0.3 objects using the same defines as
`harness/oracle_build.sh`. Run from the repository root.

```sh
python3 -I harness/rule_check.py --build
python3 -I harness/rule_check.py RuleTermOrder
build/lanes/drules/judge build/oracle/home RuleTermOrder RuleAndMask
```

The last command lists the opcodes each Ghidra class registers for. Use
`--cases 100 --min-firing 1` for quick iteration. The default minimum is
2,000 different input rows that triggered at least one application per rule.
The runner checks the number of rows, every byte of each event, the final
state and counters. A successful rewrite that undoes itself is still visible.
The built-in corruption test checks event deletion, input kind, opcode, count
and extra or missing rows.

## Adding a rule in a separate package

Give both the package and its `dcore` and `drules` dependencies the caps
`[.Fs, .Env, .Stdio]`. Use the full C++ class name, including Rule. Supply
the exact opcode list in order. An empty list means all opcodes. In Blood:

```blood
pub fn lookup(name: str) -> Option<drules.Rule> {
    match name {
        "RuleTermOrder" => .Some(drules.Rule.new(name, [11,12,19,21,22,26,27,28,32,38,39,40,41,42,47,49], term_order)),
        _ => .None,
    }
}

fn term_order(mut f: dcore.Funcdata, op: u32) -> Result<u32, drules.Unsupported> {
    if !f.vars[f.input(op, 0).to_u64()].is_constant() || f.vars[f.input(op, 1).to_u64()].is_constant() { return .Ok(0) }
    f.op_swap_input(op, 0, 1)
    .Ok(1)
}

pub fn main() -> u8 { provide { std.sys.SystemStdio } { drules.judge_main(lookup) } }
```

Build with `python3 -I harness/lane.py PACKAGE run PACKAGE.main build/lanes/PACKAGE/run`.
The new lane need only supply a lookup and generators. In a harness under
`harness/`, use the following pattern with its own binary path.

```python
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_check as rc

rc.build_judge()
g = rc.Graph()
x = g.inp(4)
g.op('INT_ADD', 4, g.const(4, 1), x)
score = rc.check('RuleTermOrder', [g], rc.ROOT / 'build/lanes/drules/run')
print(score)
assert score.differences == 0 and score.firing == 1
```

`check(name, graphs, binary)` accepts any iterable of Graph or complete text
lines. Score fields are name, cases, firing, applications and differences.
`Graph(blocks=1, edges=(), mode=0, breaks=0)` accepts (source, target)
pairs. `inp(size, offset=None, free=False)`, `const(size, value)` and
`op(code, size, *args, b=0, pc=None, hold=False, flip=False, transformed=False)` return integer node IDs.
Use size zero for no output. Opcodes are integers or strings without CPUI_.
`g.line(name)` serializes the case. `rc.mask(size)`, `rc.SIZES` and
`rc.edge(rng, size, i)` provide uintb masks, byte widths and edge values.
Generate valid SSA. Use distinct, nonoverlapping input offsets. Use a fresh
constant per read when checking masks. Give each MULTIEQUAL as many inputs
as its block has incoming edges. Use reachable blocks numbered in reverse
postorder, with block 0 the entry.

## Text format

One function per line. Separate tokens with one space. All numbers are
unsigned decimal. The header is `RuleClass mode breaks blockCount edgeCount`
followed by the indicated pairs of block IDs. Each of the following records
allocates the next zero-based node ID, except a table or an operation without output.

* `I size offset` declares a unique-space input. `F size offset` is a free read.
* `C size value` declares a constant. Values are limited to Ghidra's uintb.
* `J opIndex` or `g.iop(index)` references an earlier op by creation index.
* `O block pc opcode outSize hold inputCount ids...` appends an operation.
  Hold bit 1 marks the output auto-live. Bit 2 sets boolean_flip on a CBRANCH (printed as ~). Sequence times start at zero
  and follow creation order. The pool visits ascending (pc, time).
* Optional trailing `M nz consume ...` supplies one pair per node. Mode bit
  1 requests Funcdata::calcNZMask. Bit 2 requests that and ActionDeadCode.
  The C++ judge emits the resulting M record before running the rule. Python
  appends it to the graph for Blood, isolating the rule from analysis passes
  still under construction. Mode 2 requires live sinks such as held outputs
  or RETURN. The judge rejects any case where analysis changes the graph.
  Mode bit 4 leaves heritage at pass zero for delayed removal tests. Bit 8 runs heritage on the supplied graph for CSE. Use one or the other.
* Breaks bits 4 and 8 are permanent and temporary rule action breaks. Shift
  the action flags 1, 2, 4, 8 left by four for pool start, temporary start,
  action, temporary action respectively.

Example input and output:

```text
RuleTermOrder 0 0 1 0 C 4 0 I 4 16 O 0 0 19 4 0 2 0 1
A0:1 B0 0:0:19 u4:268435456/0,i4:16,c4:0|Z1:2:1:1:1 B0 0:0:19 u4:268435456/0,i4:16,c4:0
```

Events are separated by a vertical bar. A records sequence time and change
count. P records a breakpoint. Z records total changes, rule tests, successful
rule applications, pool tests and changed sweeps. B lists a block and its
ordered successors. Each op lists pc, sequence time and opcode, a star when
collapsible, then output and inputs. Nodes show kind, byte width, offset,
defining time for written values and ! for auto-live. A dash means no output.

## Running actions

`drules.lookup(name)` covers the first 53 registrations of oppool1, through
RuleCollapseConstants. The complete pool and its cross-package lookup live in
`dpool`. The callback supplied to `Rule.new` returns `.Ok(n)` for a change count
or `.Err(drules.Unsupported...)` for a missing fact. A rule with an empty
opcode vector is tested on every opcode. For an architecture-specific rule
without any eligible opcodes, set `rule.disabled = true`.

Build `Action.new(.Group, flags)` or `Action.new(.RestartGroup, flags)` with
ordered `children`. For `.Leaf`, set `run` to a callback taking a mutable
Funcdata and Control and returning the same result as a rule. For `.Pool`, use
`a.pool.add_rule(move rule)`. Combine `REPEAT`, `ONCE` and `ONE_CHANGE` as in
action.hh. Call `a.perform(mut f, mut ctl)?` until the result is nonnegative.
The result counts changes since the action started. A negative result signals
a breakpoint and retains both the current op and the next rule index.
`a.reset()` starts a new function. `a.reset_stats()` and
`a.clear_breakpoints()` recurse separately. Both action and rule statistics
expose `tests`, `applied`, and `breaks`. Set `BREAK_START`, `TEMP_START`,
`BREAK_ACTION` or `TEMP_ACTION` in the latter. A start break precedes the
increment of tests and resuming from it bypasses that increment.

For a restart group, set `max_restarts` and supply a `Control.clear` callback
that clears function analysis. A request may set either `ctl.restart_pending`
or `f.restart_pending`. Jump table recovery suppresses restarts. `ctl.exceeded`
records the maximum-restart warning. Debug console commands, warning strings,
and architecture configuration stay with the caller.

The engine orders operations by address and sequence time, independently
of block order. Inserts ahead of the current op can be visited in the same
sweep. Changes to an opcode restart the per-opcode rule list. Rule breaks
interrupt before this test, as they do in ActionPool::processOp.

## Shared graph extensions and helpers

* `g.table(op_index, addresses)` writes `T opIndex count target...` for a
  labelled BRANCHIND jump table. It does not allocate a node. The destinations
  are byte offsets in code space.
* `g.op(..., transformed=True)` sets bit 4 of hold for a previously processed
  CPOOLREF. Output marks that op with `^`.
* `drules.equivalent(f, a, b)` tests functional equality of two varnodes.
  `drules.dump(f, mut out)` writes the standard graph. For graphs with more
  than one storage space, `drules.dump_state(f, true, mut out)` qualifies
  each location with its address space.
* Rule helpers local to this package cover CSE hashing, matching, finding
  a substitute in a block and common-dominator placement, collecting and
  distributing additive terms, creating a subpiece at its input definition,
  building a binary operation before another operation, replacing an op with
  a unary assignment or constant, and evaluating integer and floating point
  constants. They use the public dcore graph-editing operations. CSE and
  mask-sensitive rules require the caller's heritage and consume information.
  Join-space slice creation without a physical layout reports AddressSpace.
  Symbol transfer and union-field resolutions are outside the untyped judge.
