# Where Blood made the port hard

One line each: what Ghidra does, what Blood lacked or did, and the state. The eight reports made before the port are listed in `STATUS.md`.
- To reduce: in a generic fn with `T: std.Copy`, `v[i] = v[i - 1]` in a loop leaves a "live view" that refuses a later `v[at] = x` (pkg/sleigh/context.blood insert_at, 2026-12-25). Check with a concrete type too.
- Blood gap: a closure cannot be kept in a local (`let ok = |c| ...`), only passed straight to a call; a small helper has to become a top-level fn.

## Sanguinate integration, 2026-12-26

- [Minimal lint contradiction](docs/blood-split/README.md). The suggested removal of a clone turns a successful lint into a view_escapes refusal. Moving the clone to the slice works. The eleven-line reduction and all three outputs were sent to the local lead for reproduction.
- [Generic vector shift](docs/blood-copy/README.md). Both orders reproduce live_view on the generic direct assignment. Both controls pass. This matches a variant of existing issue 1273. The small program supplies no evidence for a separate memory defect.
- Profile builds using a separate arithmetic program reported one stale standard-library reserve instance with zero discarded counts. Many functions remain unprofiled. This run supplies no evidence of incorrect generated code.
