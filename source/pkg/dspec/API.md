# Processor and compiler configuration

`dspec.load(processors, target)?` resolves a language and compiler such as
`x86:LE:64:default:gcc` under a Ghidra Processors directory. It returns one
`Specification`. For multiple selections, keep a `Catalog.read(processors)?`
and call `catalog.entries[catalog.resolve(target)?].load()?`. When the SLEIGH
language is already available, use `selection.read(language)?`. The resolver
uses the exact compiler ID first, then a unique prefix, then the first
compiler for a request for `default`. It includes deprecated definitions.
A nested definitions directory may refer to files in the main languages directory.

The selected IDs and paths are on the record. Space IDs refer to
`spec.arch.spaces`. Offsets are bytes and scope endpoints are inclusive.

* `arch` holds the dproto conventions, aliases, evaluation choices, storage
  and effects, spacebases, tracked registers, register metadata, memory
  blocks and global and volatile ranges. Use `arch.tracked_at(space, pc)`
  to query the last applicable set.
* `organization` can move directly into `dtypes.TypeFactory.new`.
  `context`, `splits`, `lane_masks`, `readonly`, `incidental`, `no_high_ptr`,
  `symbols`, `aggressive_trim` and `funcptr_align` supply the other settings.
  Function pointer alignment counts low bits. Use `pointer_bounds(space)`
  and `deadcode_delay(space)` for effective values including defaults.
* `injections` holds each payload in load order. Kinds 1 through 4 mean
  call fixup, callother fixup, prototype injection and executable script.
  Each record retains its source, target names, flags and ordered operands.
  `segments` and `jumps` refer to these records by index. `userops` maps
  specialized operation names to their SLEIGH indices.
* The dproto documents retain additional XML metadata. Unexpected elements
  raise `dproto.SpecError.Invalid` with the element and parent names.
  Malformed XML raises `dproto.SpecError.Xml` with an offset.

## Raw functions

```blood
let (c, spec) = dspec.read_case(processors, target, args)?
```

The first four arguments are a code file, decimal base, decimal entry and
stage. Remaining arguments describe script declarations, symbols and image
overrides. The harness extracts these with `dspec_check.inputs`. The default
uses the original script layout. Pass `aligned=True` for the joined engine
to honor the selected ABI when laying out records and stack arguments.
`dspec_check.extras` supplies separate volatile and stack return directives.

`spec.arguments(args)?` returns the ordered dcore configuration.
`spec.read_case(args)?` applies it through the dcore reader and sets
`c.f.funcptr_align`. The result is at the end of varnode properties.
The raw adapter recognizes self-copy and indirect-call fixup bodies.
General SLEIGH snippet compilation and execution are outside this reader.
The existing dcore file interface decodes the SLA again for its own engine.

## Checks

Run `python3 -I harness/dspec_check.py` with the oracle objects built.
Use `--skip-build` for a repeat run and `--stage fixtures`, `--stage pairs`
or `--stage planted` to isolate a comparison. Package checks use
`python3 -I harness/lane.py dspec check`, then `test` and `lint`.

The fixture comparison checks the complete argument sequence, image bytes
and graph invariants. The installed comparison loads a new C++ architecture
per selection. It checks context and tracked values at range endpoints,
effective property transitions, prototype metadata and effects, layout,
spaces, symbols and injection metadata. The source bodies and targets are
checked against the XML retained by that load. A matching error is counted
separately from successfully loaded settings. The dproto comparison covers
parameter assignment and trial recovery.
