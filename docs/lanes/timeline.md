# Offline timeline

Exsanguinate renders a local event file as a self-contained HTML page.

```sh
exsanguinate timeline EVENTS.json > timeline.html
```

The Time table lists saved snapshots and their recorded thread counts. Select a snapshot in the table or move through the saved rows using **Previous snapshot** and **Next snapshot**. The Threads table shows each observation at the selected snapshot, including its event label and source location. Choose a thread in the table or in **Follow thread**. The selection persists across snapshots, and the page reports when that thread has no record at the selected snapshot. Source locations are displayed as text.

## Event file

Supply a UTF-8 JSON array with one object per observed thread at a snapshot. For example, these self-authored records describe a toy bakery.

```json
[
  {"snapshot": 0, "thread": "baker", "label": "Fills tray", "file": "toy/muffins.blood", "line": 4},
  {"snapshot": 0, "thread": "oven", "label": "Preheats", "file": "toy/oven.blood", "line": 12},
  {"snapshot": 7, "thread": "baker", "label": "Moves tray", "file": "toy/muffins.blood", "line": 9}
]
```

Each object has exactly these five keys, each present once.

| Key | Value |
| --- | --- |
| `snapshot` | Unsigned decimal JSON integer from 0 through 18446744073709551615. Rows follow nondecreasing snapshot order, and gaps are allowed. |
| `thread` | Case-sensitive string ID, up to 128 UTF-8 bytes. Each ID occurs at most once per snapshot. |
| `label` | Event label, up to 512 UTF-8 bytes. |
| `file` | Source file label, up to 512 UTF-8 bytes. The command treats it as text. |
| `line` | One-based decimal JSON integer from 1 through 2147483647. |

Use 1–4096 rows in a regular file of up to 1,048,576 bytes. Text fields must contain a character other than an ASCII space and exclude ASCII control characters and DEL. Integer fields use plain decimal digits. Row order within a snapshot is preserved. Malformed JSON or an invalid row fails the command with a diagnostic on stderr and no HTML on stdout. The command validates all rows before rendering, escapes labels into HTML text, and uses a page policy that permits its own inline navigation script and blocks external resources.

## Verification

After wiring the command and building Exsanguinate, run the headless Chromium check with a local Playwright and Chromium installation. `PLAYWRIGHT_PATH` and `HEADLESS_SHELL` can point to an existing package and executable.

```sh
node harness/timeline_check.mjs build/exsanguinate
```

The harness writes its own temporary JSON fixtures and exercises the CLI, both tables, thread persistence and missing records, boundary snapshots, literal display of HTML-like text, and offline page loading.

## Behavioral reference and scope

The behavior reference is Ghidra 12.0.3's Apache-2.0 Time and Threads UI in `DebuggerTimeProvider.java`, `DebuggerSnapshotTablePanel.java`, and `DebuggerThreadsPanel.java`. The Blood implementation and its event schema are original. This is an offline timeline for the documented JSON only. Native Ghidra trace import, trace collection, process attachment, live debugging, and target execution are outside its scope.
