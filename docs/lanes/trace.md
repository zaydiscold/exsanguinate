# Read a saved Ghidra trace

Use a packed Trace item saved by Ghidra 12.0.3. The reader runs in the native executable and leaves the input unchanged.

```sh
build/exsanguinate trace sample.gzf > trace.json
build/exsanguinate trace --timeline sample.gzf > trace.html
```

The JSON contains the packed item name, a `threads` array ordered by object key and a `snapshots` array ordered by signed snapshot key. Each thread has a numeric `key` and its canonical object `path`. The list includes threads with no events. It requires a path to a canonical thread container whose links were all present at some common instant.

Each snapshot includes `snapshot`, `real_time_ms`, the stored `schedule` string, `version`, a nullable `description` and a nullable `event_thread`. A direct thread key takes precedence over the root EventScope's event thread at that snapshot. An explicit reference can survive even if the thread is absent from the roster. An event thread includes `key`, `path` and its `name` at that snapshot. A missing display value gives an empty string. Negative scratch snapshots and gaps retain their original keys. Use a JSON decoder that preserves 64-bit integers.

The optional HTML timeline starts in **All events** and displays the saved event at each snapshot. Use the snapshot buttons or **Previous snapshot** and **Next snapshot** to move through time. Select an event thread in the event row or **Follow thread** to keep it selected across snapshots. The event row still shows what was recorded at the current snapshot. When the followed thread has no event there, the selection summary says so. An absent event says nothing about whether the thread was running. The separate [timeline command](timeline.md) accepts a different JSON event format.

## Supported storage

The reader checks the packed item type, compressed data and checksum, then walks the database's long-key tables. It reads `Snapshots`, `ObjectSchema` and `Objects` at schema version 0 and `ObjectValue` at version 1. It follows named attributes, bracketed elements, schema defaults and the serialized aliases for `_event_thread` and `_display`. Object relationships use inclusive snapshot ranges. Empty traces can omit the root object and schema records.

The tested scope covers canonical tree paths and string-valued display names. Recursive schemas, arbitrary cross-links, a thread as the root, other Ghidra versions and full database integrity checks are outside the verified scope. The command reads saved metadata only. It does not interpret schedules, reconstruct registers or memory, connect to a target or execute a program.

Packed input, expanded payload and rendered output each have a 128 MiB limit. The reader allows up to 1,048,576 records per selected table and 8,388,608 link visits for the roster. HTML accepts up to 4,096 snapshots. Use JSON for larger traces. Unsupported formats or limit failures produce a diagnostic and no partial output.

## Reproduce the comparison

After building with the pinned Blood toolchain, run the headless reference check from the repository root with Node and a local Playwright Chromium installation. Set `PLAYWRIGHT_PATH` or `HEADLESS_SHELL` to use a specific installed copy.

```sh
python3 -I harness/build.py --lint
PATH=/Applications/ghidra_12.0.3/support:$PATH python3 -IB harness/trace_check.py build/exsanguinate
```

[The harness](../../harness/trace_check.py) acquires a Ghidra slot. [SangTrace.java](../../harness/trace_script/SangTrace.java) creates scripted events in temporary traces, saves each packed file, releases the original and reopens the saved database with `OpenMode.IMMUTABLE`. The harness compares the full native JSON against `getAllThreads()`, `getAllSnapshots()` and the per-snapshot getters. Only the unordered thread collection is sorted for comparison.

| Synthetic case | Snapshots | Listed threads | Coverage |
| --- | ---: | ---: | --- |
| empty | 0 | 0 | Empty database and timeline |
| sample | 5 | 2 | Scratch time, schedule, null description, UTF-8 rename and event fallback |
| nested | 5 | 3 | Aliases, duplicate local indices in separate processes, direct precedence, idle and disconnected objects |
| large | 4,097 | 512 | Multiple database pages, a 41,000-byte description and HTML limit |

The comparison also checks input preservation, three usage errors, HTML escaping, the inline script digest and seven invalid files. Four invalid files have a freshly compressed payload and matching checksum to exercise inner table, XML, string-length and display-type checks.

After releasing the Ghidra slot, the harness acquires a Chromium slot and opens the generated local HTML files in an offline context. [The browser check](../../harness/trace_timeline_check.mjs) compares every rendered snapshot and event row with Ghidra's reopened data. It checks literal HTML characters and Unicode, keyboard selection, previous and next boundaries, missing events, thread renames and the empty state. It also verifies that the page makes only its initial local request and reports no browser errors.

Observed with Ghidra 12.0.3 and Blood 0.0.25 on the development Mac.

```text
4 Ghidra traces matched, 4107 snapshots, 517 listed threads, 7 malformed inputs refused, timeline markup and limit checked
Offline Chromium matched 10 snapshot rows and 10 event rows and verified empty state, escaping and thread navigation.
```

Storage and behavior references are the Apache-2.0 sources in Ghidra 12.0.3's Framework-TraceModeling module, especially DBTraceSnapshot, DBTraceThreadManager, DBTraceThread, DBTraceObjectManager, DBTraceObjectValueData, SuccessorsRelativeVisitor, XmlSchemaContext, TraceObjectSchema and KeyPath. See the [Ghidra license](../../LICENSE-GHIDRA.txt).
