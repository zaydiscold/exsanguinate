# Script a saved project

`exsanguinate script PROJECT.json SCRIPT.json` applies an ordered list of edits and
assertions to one saved v1 workbench project. It reads the two files, stages changes
in memory and writes one project JSON value to stdout on success. Validation and
operation failures leave stdout empty. Both inputs are read-only. Choose a separate
output path when redirecting stdout because the shell opens that path before the
command starts.

```sh
exsanguinate script project.json review.json > reviewed.json
exsanguinate workbench reviewed.json > reviewed.html
```

## Script v1

```json
{
  "version": 1,
  "operations": [
    {"op": "assert_function", "address": "0x1000", "name": "FUN_1000"},
    {"op": "rename_function", "address": "0x1000", "from": "FUN_1000", "name": "read_header"},
    {"op": "set_label", "address": "0x1000", "name": "header_entry"},
    {"op": "set_comment", "address": "0x1000", "type": "EOL", "text": "Header starts here."},
    {"op": "set_bookmark", "address": "0x1000", "type": "Note", "category": "Review", "description": "Verify header bounds."},
    {"op": "assert_label", "address": "0x1000", "name": "header_entry"}
  ]
}
```

Every operation requires a string `op` and an `address` with a lowercase `0x` prefix
and one to sixteen hexadecimal digits. Matching uses the unsigned address value.
Optional `project_sha256` at the top level is a 64-digit lowercase digest of the
exact project input bytes, including whitespace. A mismatch aborts the whole
script. The script rejects unexpected or duplicate fields. The project must pass
the native workbench validator and have unique root fields and unique fields
within each function, label, comment or bookmark row.

| Operations | Additional required strings | Target and behavior |
| --- | --- | --- |
| `set_label`, `assert_label` | `name` | The workbench-editable label at the address. Creation uses the `Exsanguinate` namespace, `USER_DEFINED` source and a non-primary label. |
| `set_comment`, `assert_comment` | `type`, `text` | The comment at the address with this type. `EOL` and `end-of-line` select the same type. Other type strings match exactly. |
| `set_bookmark`, `assert_bookmark` | `type`, `category`, `description` | The bookmark at the address with this exact type and category. A missing saved category or description is equivalent to an empty string. |
| `rename_function` | `from`, `name` | An existing function at the exact entry address. Its current name must equal `from`. The first rename records its original name and any readable name in the workbench provenance fields. |
| `assert_function` | `name` | An existing function at the exact entry address with this current name. |

The set operations insert a row when the target is absent and edit its value when
one row matches. Multiple matches abort the transaction. A successful assertion
requires one matching row with the exact supplied value. Operations see the
results of all earlier operations, which makes assertions usable both before and
after an edit. To create a bookmark that behaves like the workbench checkbox, use
type `Note`, category `Exsanguinate` and an empty description.

The operation limit is 64. Input limits are 512 KiB for the script and 16 MiB for
the project. The output project also has a 16 MiB limit. Text limits are 1,024
UTF-8 bytes for labels, 65,536 for function names, 4,096 for comment text and
bookmark descriptions, and 256 for types and categories. Types and new names must
be nonempty. Comment and bookmark text may be empty. New text must use XML-safe
characters.

When no operation changes a value, the result is the original byte stream. A
changed result can reformat the root and the edited arrays and rows. Untouched
values retain their original JSON spelling, including opaque values and large
number literals. Status 1 indicates invalid JSON, schema, bounds on the operation
count or output, or a failed operation. Status 2 indicates usage or input/output
failure, including an oversized input file. Operation errors identify the
one-based position in the manifest.

## Ghidra workflow

The model is the local Headless Analyzer workflow that selects a saved program
with `-process` and applies a `-postScript` to its `currentProgram`. In Ghidra,
`GhidraScript` exposes `FlatProgramAPI` helpers such as `createLabel`,
`setEOLComment` and `createBookmark`. Function renaming uses
`Function.setName`. The Blood command implements analogous saved metadata edits
as a fixed JSON operation list. Its scope is the v1 workbench JSON format and the
operations documented above. References are the NSA Ghidra project and its
Apache-2.0 documentation. [Ghidra 12.0.3 Headless Analyzer guide](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.0.3_build/Ghidra/RuntimeScripts/Common/support/analyzeHeadlessREADME.md),
[GhidraScript](https://ghidra.re/ghidra_docs/api/ghidra/app/script/GhidraScript.html),
[FlatProgramAPI](https://ghidra.re/ghidra_docs/api/ghidra/program/flatapi/FlatProgramAPI.html),
[Function](https://ghidra.re/ghidra_docs/api/ghidra/program/model/listing/Function.html),
[Ghidra license](https://github.com/NationalSecurityAgency/ghidra/blob/master/LICENSE).

## Verification

```sh
python3 -I harness/script_project_check.py build/exsanguinate
```

The harness exercises the native CLI and loads the generated workbench in Node
with a minimal DOM shim. It checks reopened annotation and rename state followed
by a workbench export. It also checks exact-input digests, stale names, ambiguous
targets, failure after a staged edit, untouched input files and size limits.
