# Call, stack, and switch actions

The decompiler passes one `dcore.Funcdata` and the program's `dproto.Architecture`.
The call list keeps the same order as `f.calls`, since a `FSPEC_SPACE` operand
addresses a call by index. Keep `FuncCallSpecs` and its trial sets between passes.
The `FuncProto` on the current function is distinct from those at individual
call sites. A prototype parameter uses architecture-space addresses. The runtime
translates official stack and join spaces at the p-code boundary.

- `action_stack_ptr_flow` takes a persistent `StackFlow` and `Vec<StackCall>`.
  Copy each changed effective extrapop back to the corresponding call spec.
- `action_active_param` uses the core's trial movement analysis and maintains
  called-function trial sets, model resolution, and restrictions on local storage.
  Prepare its context using `stack_alias_boundary`.
- `action_input_prototype` and `action_output_prototype` take optional high-level
  varnode types indexed by ID. Omit these for profiles without high variables.
- `action_start_types` takes persistent `ProcessingState`. Apply
  `reset_start_types` when the type-recovery action is enabled. Pass the current
  varnode creation index to `action_start_cleanup`.
- `action_deindirect` takes function lookup results and propagated function
  pointer prototypes. The caller retains indirect and prototype overrides when
  restarting analysis.
- `action_force_goto` appends target block IDs to the per-source-block goto list.
  The structural graph consumes that list.
- `action_constant_ptr` asks its caller to resolve pointer encodings for the
  given space and code context and returns type bindings for generated nodes.
- `action_restrict_local` returns storage ranges for the caller's scope.
  `action_prototype_warnings` appends header and address-associated comments.
- Use `dact` for DoNothing, RedundBranch, DeterminedBranch, Stop and full
  LaneDivide. The initial DirectWrite, ActiveParam and ReturnRecovery paths
  call the existing core actions. Core also owns raw flow and unreachable nodes.

The basic switch code discovers a bounded model along a single determining
path. It emulates address-calculation p-code, inverts extensions and constant
offsets for case labels, and folds basic guards. Switch normalization consumes
the earlier value range when available and requests a restart for a truncated
one-entry table. General model matching, second-stage address recovery,
override models and address/load sanity checks are still outstanding.
Entry and return injections can insert a supplied compiled payload.
Selecting and compiling a payload from an architecture specification, and the
implicit this-pointer type recommendation, need their respective adapters.

## Differential commands

```sh
python3 -I harness/lane.py dcall run dcall.main build/lanes/dcall/run
python3 -I harness/dcall_check.py --cases 4800
python3 -I harness/lane.py dcall test
python3 -I harness/lane.py dcall lint
```

The judge observes individual applications in the Ghidra console and runs Blood
on each captured input. It compares p-code, ordered CFG edges, selected varnode
flags, prototype data and trial state for actions that use them. Normalizesetup
also runs the normalize profile on fixtures that use the default profile.
The corruption test changes a counter, a block identifier and a trailing
operand and checks that only those rows differ.

| Action | Generated changes / invocations | Fixture changes / invocations |
| --- | ---: | ---: |
| StackPtrFlow | 4,600 / 5,200 | 0 / 1,325 |
| ShadowVar | 3,600 / 4,800 | 0 / 1,325 |
| MultiCse | 3,600 / 4,800 | 0 / 1,325 |
| ExtraPopSetup | 4,200 / 4,800 | 79 / 175 |
| Constbase | 4,800 / 4,800 | 162 / 175 |
| PrototypeTypes | 4,800 / 4,800 | 165 / 165 |
| Spacebase | 4,800 / 4,800 | 145 / 941 |
| VarnodeProps | 4,800 / 4,800 | 42 / 941 |
| ForceGoto | 3,600 / 4,800 | 0 / 901 |
| FuncLink | 4,800 / 4,800 | 83 / 165 |
| FuncLinkOutOnly | 2,400 / 4,800 | 6 / 10 |
| DefaultParams | 3,600 / 4,800 | 87 / 175 |
| ParamDouble | 3,600 / 4,800 | 1 / 901 |
| InternalStorage | 3,600 / 4,800 | 2 / 175 |
| Segmentize | 4,800 / 4,800 | 0 / 941 |
| StartTypes | 3,600 / 4,800 | 165 / 429 |
| StartCleanUp | 3,600 / 4,800 | 165 / 165 |
| PrototypeWarnings | 4,400 / 4,800 | 0 / 165 |
| SwitchNorm | 4,800 / 4,800 | 7 / 429 |
| ActiveParam | 9,600 / 9,600 | 100 / 901 |
| ActiveReturn | 4,800 / 4,800 | 45 / 429 |
| InputPrototype | 3,600 / 4,800 | 39 / 165 |
| OutputPrototype | 4,000 / 4,800 | 31 / 175 |
| NormalizeSetup | 4,800 / 4,800 | 100 / 162 |
| LikelyTrash | 3,600 / 4,800 | 0 / 429 |
| UnjustifiedParams | 3,600 / 4,800 | 1 / 429 |

All rows above matched on December 28, 2026. An action with zero fixture
changes has only generated evidence for its changing cases. Deindirect,
ConstantPtr, RestrictLocal, live injections and lane-record collection lack
this lane's independent differential check.

Blood revision `2b99255f1be4559374d97afedc34193628bab921` accepted
`lane.py dcall check` but the release entry build reported `unbound_name`
for definitions in `call_spec.blood`. Renaming it to `call_setup.blood`
allowed the same build to resolve them.
