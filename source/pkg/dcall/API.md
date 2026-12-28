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
- `action_deindirect` takes function lookup results and propagated function
  pointer prototypes. The caller retains indirect and prototype overrides when
  restarting analysis.
- `action_force_goto` appends target block IDs to the per-source-block goto list.
  The structural graph consumes that list.
- `action_constant_ptr` asks its caller to resolve pointer encodings for the
  given space and code context and returns type bindings for generated nodes.
- Use `dact` for DoNothing, RedundBranch, DeterminedBranch, Stop and full
  LaneDivide. The initial DirectWrite, ActiveParam and ReturnRecovery paths
  call the existing core actions. Core also owns raw flow and unreachable nodes.

The basic switch code takes an already recovered bounded model. It emulates
address-calculation p-code, inverts extensions and constant offsets for case
labels, and folds basic guards. Discovering and matching models, multistage
recovery, override models and address/load sanity checks are still outstanding.
Entry/return p-code injection and the implicit this-pointer type recommendation
also need their architecture and local-symbol adapters.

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
| ActiveParam | 9,600 / 9,600 | 100 / 901 |
| ActiveReturn | 4,800 / 4,800 | 45 / 429 |
| InputPrototype | 3,600 / 4,800 | 39 / 165 |
| OutputPrototype | 4,000 / 4,800 | 31 / 175 |
| NormalizeSetup | 4,800 / 4,800 | 100 / 162 |
| LikelyTrash | 3,600 / 4,800 | 0 / 429 |
| UnjustifiedParams | 3,600 / 4,800 | 1 / 429 |

All rows above matched on December 28, 2026. An action with zero fixture
changes has only generated evidence for its changing cases. The other actions
lack this lane's independent differential check.

Blood revision `2b99255f1be4559374d97afedc34193628bab921` accepted
`lane.py dcall check` but the release entry build reported `unbound_name`
for definitions in `call_spec.blood`. Renaming it to `call_setup.blood`
allowed the same build to resolve them.
