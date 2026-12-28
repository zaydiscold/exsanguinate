# Saved Program Diff sets

Use these address sets to review changes to references, equates, defined data,
and functions in Exsanguinate v1 project JSON. The sets are opt-in.

```sh
exsanguinate diff --sets BASE.json TARGET.json
exsanguinate diff --sets BASE.json TARGET.json BASE.bytes TARGET.bytes
```

The report remains version 1 and uses sorted, coalesced, half-open ranges.
The command includes each category that has differences. Counts stay exact
when a category has more than 512 ranges. The original `diff` invocation
continues to emit its existing categories.

| Category | Saved fields compared | Reported addresses |
| --- | --- | --- |
| `references` | Flat-memory target, reference type or kind, operand, primary flag, offset or shift | Source sites in shared memory. A known initialization mismatch excludes the site. |
| `equates` | Addressed `equate_reference` markup by operand and name, with its saved numeric value | Operand sites |
| `defined_data` | Saved datatype name, category, size and display settings | Union of the changed definitions’ saved extents that intersect shared memory. A definition with no saved size uses its start address. |
| `functions` | Saved non-import name, body ranges or extent, prototype, return type, stack frame, register variables and analyzer signature fields | Function entry addresses |

A reference saved at both project and function scope counts once.
Fallthrough references, reference provenance and local symbol IDs are
excluded from comparison. Addresses, reference operands and offsets, equate
values and defined-data sizes are normalized. Function ranges are compared as
address sets, so splitting a range into adjacent pieces produces the same result. Equate declarations
without address references and defined-data display values or type-info
comments have no effect on these sets.

Ghidra 12.0.3 `ProgramDiff` expands reference changes to code-unit extents
and compares the full saved type and function models. The v1 Exsanguinate
schema lacks a complete code-unit listing, stable reference-symbol associations,
complete datatype equivalence information and the full Ghidra function model.
Reference addresses use the saved source site. Defined-data comparison uses the
exported instance fields. The project formats preserve different subsets of
metadata, so cross-format results can include differences in which fields were
saved. The packed and native readers do not currently supply equate and
defined-data rows.

The test builds two original XML projects and runs them through `import-xml`
and `diff --sets`. It also checks a native ELF fixture through `analyze`. An
optional headless Java oracle constructs equivalent in-memory Ghidra projects
and compares `REFERENCE_DIFFS`, `EQUATE_DIFFS`,
`CODE_UNIT_DIFFS` and `FUNCTION_DIFFS`. The oracle uses one-byte code units
at the changed reference sites and keeps instructions and context equivalent
to isolate the defined-data differences in `CODE_UNIT_DIFFS`. It also saves
the fixture as two Ghidra packed archives, then compares the reference and
function results after `import-gzf`.

```sh
python3 -I harness/build.py --lint
python3 -I harness/diff_sets_check.py build/exsanguinate
PATH=/Applications/ghidra_12.0.3/support:$PATH \
  python3 -I harness/diff_sets_check.py build/exsanguinate --ghidra /Applications/ghidra_12.0.3
```
