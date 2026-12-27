# Transferring saved workbench edits

Use a fresh output path. Shell redirection truncates an existing file before the command reads its inputs.

## Transfer a reviewed selection

```sh
B=build/exsanguinate
"$B" compare BASE.json TARGET.json --html > review.html
```

Open the comparison in a browser. Accept or reject individual matches and download the review as `decisions.json`. Keep both original project files unchanged.

```sh
"$B" transfer BASE.json TARGET.json --review decisions.json > reviewed.json
"$B" workbench reviewed.json > reviewed.html
```

**Only explicit accepts are eligible.** A rejected or omitted match contributes no rename, comment or bookmark. Acceptance keeps all the conflict and ownership checks below. If no edit survives, reviewed transfer returns the exact target bytes. A malformed review, stale input or invalid pair fails the entire operation with a diagnostic on stderr and no project bytes on stdout.

### Review file

The file is a UTF-8 JSON object without a byte order mark. The review and each project have separate 16 MiB limits. All four keys are required.

| Key | Value |
| --- | --- |
| `exsanguinate_review` | Integer literal `1` |
| `base_sha256` | Lowercase SHA-256 hex digest of the complete original BASE file |
| `target_sha256` | Lowercase SHA-256 hex digest of the complete original TARGET file |
| `decisions` | Array of explicit decisions. An empty array approves nothing. |

Each decision has exactly three string fields. A sample entry follows.

```json
{"before":"0xa","after":"0x10a","decision":"accept"}
```

Use `accept` or `reject`. Copy both entry addresses from one pair in the comparison's `matched` array. Addresses use `0x` followed by lowercase hexadecimal digits without leading zeroes, except `0x0`. Keep them as strings, including above the JavaScript safe integer range. A matched pair can have an uncertain body or call comparison. Entries in the separate `uncertain` array have no reciprocal pair and cannot be selected.

Transfer recalculates matches across both complete projects before applying any choice. It rejects unknown or repeated review fields, repeated source or destination addresses, mismatched pairs and ambiguous project records. A whitespace-only change to either input invalidates the review. The hashes identify the file versions. Anyone with the files can create a decision list, so check its origin before use.

## Transfer every eligible match

The original two-input invocation applies the same transfer policy to all reciprocal matches. It makes no use of saved decisions.

```sh
build/exsanguinate compare BASE.json TARGET.json
build/exsanguinate transfer BASE.json TARGET.json > updated.json
build/exsanguinate workbench updated.json > updated.html
```

## Transfer policy

Both v1 projects need the same nonempty processor. Transfer rejects duplicate function addresses. For workbench renames the normalized C comparison checks the saved original declaration spelling. The target retains its code, references and unrelated fields. Untouched JSON values keep their original spelling, including high-precision numbers. A changed project can have different outer whitespace and field order. Output must pass the native workbench validator and fit its 16 MiB input limit.

- A unique source symbol or saved rename can replace a generated `sub_` or `FUN_` name. The previous spelling becomes `original_name`. Imports, existing edits, readable names and destination name collisions are skipped.
- Entry comments and bookmarks follow a matched function even when its body changed. Interior records require matching bytes covering the offset and unique ownership in both contiguous ranges. Explicit split ranges disable interior transfer.
- Transfer copies only EOL comments up to 4096 UTF-8 bytes and Note bookmarks with empty descriptions in the `Exsanguinate` or legacy `Sanguinate` category. Copied bookmarks use the `Exsanguinate` category. Multiple source records of the same group at an address or any existing destination record in that group block the copy. Other source metadata stays behind.

The name policy follows Ghidra 12.0.3 VersionTracking FunctionNameMarkupType.java (replace default only). CommentMarkupType.java supplies the source and destination comment model. This implementation skips occupied addresses. Workbench bookmarks and the review format are local extensions. Signatures, labels, other comment types and interactive conflict resolution remain outside this subset.

## Verification

```sh
python3 -B harness/transfer_check.py build/exsanguinate
python3 -B harness/version_check.py build/exsanguinate
```

The transfer check runs the original conflict fixtures through both default transfer and explicit acceptance of every matched pair. It also checks a reordered target with 1,500 entries, 500 accepted, 500 rejected and 500 omitted. Only the 500 accepted pairs receive names and interior comments. Other fixtures exercise zero and maximum unsigned 64-bit addresses, malformed and stale decisions, repeated keys, occupied destinations, overlapping ranges and workbench reopening.

A precision regression reproduced an unrelated decimal changing from `123456789012345678901234567890.11111000` to `1.2345678901234568e+29` during transfer. The harness now checks that the original number survives at five locations under both modes.

A separate local check used a downloaded comparison review with three pairs. The accepted entry at `0x100` gained the name `decode` and a comment at `0x101`. The rejected and undecided entries retained their original names and received no comments. The result reopened in the workbench. These checks used saved project fixtures and do not establish Ghidra parity or a performance comparison.
