# Transferring saved workbench edits

Use a fresh output path. Shell redirection truncates an existing file before the command reads its inputs.

```sh
build/exsanguinate compare BASE.json TARGET.json
build/exsanguinate transfer BASE.json TARGET.json > updated.json
build/exsanguinate workbench updated.json > updated.html
```

Both v1 projects need the same nonempty processor. Transfer uses compare's reciprocal matches and rejects duplicate function addresses. For workbench renames the normalized C comparison checks the saved original declaration spelling. The target retains its code, references, and unrelated fields. Output must pass the native workbench validator and fit its 16 MiB input limit.

- A unique source symbol or saved rename can replace a generated sub_ or FUN_ name. The previous spelling becomes original_name. Imports, existing edits, readable names and destination name collisions are skipped.
- Entry comments and bookmarks follow a matched function even when its body changed. Interior records require matching bytes covering the offset and unique ownership in both contiguous ranges. Explicit split ranges disable interior transfer.
- Transfer copies only EOL comments up to 4096 UTF-8 bytes and Note bookmarks with empty descriptions in the `Exsanguinate` or legacy `Sanguinate` category. Copied bookmarks use the `Exsanguinate` category. Multiple source records of the same group at an address or any existing destination record in that group block the copy. Other source metadata stays behind.

The name policy follows Ghidra 12.0.3 VersionTracking FunctionNameMarkupType.java (replace default only). CommentMarkupType.java supplies the source and destination comment model. This implementation skips occupied addresses. Workbench bookmarks are a local extension. Signatures, labels, other comment types and interactive conflict resolution remain outside this subset.

## Verification

```sh
python3 -B harness/transfer_check.py build/exsanguinate
python3 -B harness/version_check.py build/exsanguinate
```

Both passed on local JSON fixtures in a disposable release build. The workflow reopens each successful result through workbench and checks the complete expected snapshot, repeated application, changed bodies, duplicate and conflicting evidence, overlapping ranges, missing ends, preserved edits and invalid projects. No external program or Ghidra runtime was used. No Ghidra parity or performance figures were measured.
