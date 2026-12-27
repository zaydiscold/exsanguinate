# Exsanguinate graph interchange

`export-graph PROJECT.json graphml|dot [FUNCTION_NAME_OR_ADDRESS]` writes a directed multigraph to stdout. It reads only the saved v1 project. No binary, sidecar, Ghidra installation or display is needed to export.

```sh
python3 -I harness/build.py --lint
cc -O0 -fno-inline harness/samples/demo.c -o build/graphio-demo
build/exsanguinate analyze build/graphio-demo > build/graphio-demo.json
build/exsanguinate export-graph build/graphio-demo.json graphml > build/program.graphml
build/exsanguinate export-graph build/graphio-demo.json dot > build/program.dot
# On macOS the sample's function symbol has a leading underscore.
build/exsanguinate export-graph build/graphio-demo.json dot _gcd > build/gcd.dot
```

## What each edge means

The program graph includes every saved function, even imports and isolated entries. A function's reference starts at that function's vertex. Its exact site stays in `at`. A project-level reference needs an exact named source at its site. A destination must match a function entry or one unambiguous named label. Functions take precedence over coincident labels. Only labels on retained edges appear. The exporter never guesses a containing function or creates placeholder destinations.

* `EdgeType` is the recorded kind. A memory reference stays a memory reference. `Reference` preserves the original JSON object as text, including numeric spellings and additional fields. The fields for site, destination, operand, origin and other saved details are also available separately. `scope` distinguishes function and project rows.
* Imports can mirror one reference in both arrays. The exporter matches copies one for one by all reference fields, canonicalizing addresses, string escapes and top-level member order. Function rows take precedence. `MirroredReferences` counts consumed copies. Distinct operands, repeated records and self-loops survive.
* `OmittedReferences` counts records without two resolvable endpoints after matching copies. A packed project's existing `omitted_non_memory_references` count stays separate. The graph cannot reconstruct information omitted during import.

An exact saved name, decimal address or hexadecimal address selects a block graph. Each vertex carries its saved start, exclusive end and entry flag. Each edge represents one saved `next` item, including its index and original target text. There is no inferred fallthrough, condition or branch polarity. Ambiguous selectors, missing bodies, overlapping blocks, absent entries and dangling successors fail before any graph is written.

## Identity and interoperability

`ProjectSHA256` identifies the exact input bytes. Function, label and block IDs use `f_`, `l_` and `b_` plus the canonical hexadecimal address. A rename leaves those IDs intact. Reference IDs use the source ID, SHA-256 of the normalized record and an occurrence number. Block edges use both endpoints and an occurrence number. GraphML and DOT share these IDs. DOT carries the edge ID in its `id` attribute.

The implementation adapts Ghidra 12.0.3's `AttributedGraph`, `AttributedVertex` and `AttributedEdge` with parallel edges enabled, plus GraphServices' `AbstractAttributedGraphExporter`, `GraphMlGraphExporter` and `DotGraphExporter`. GraphML declares scoped string keys. DOT maps `Name` to `label` and also displays the edge kind. Project text only enters quoted values or XML text. DOT escapes backslashes, quotes and line controls. XML preserves carriage returns via character references.

The input limit is 16 MiB, the output limit is 64 MiB, and a selected function may have up to 131,072 blocks. The exporter rejects duplicate fields on consumed records, invalid Unicode escapes and characters that cannot be emitted in XML 1.0. The existing SVG viewer has its own smaller layout limits.

## Verification

```sh
uv run --no-project --with networkx --with pydot python -B harness/graphio_check.py build/exsanguinate --ghidra /Applications/ghidra_12.0.3/Ghidra
python3 -B harness/project_graph_check.py build/exsanguinate build/graphio-demo
```

The first check compiles the repository's demo, analyzes it locally, then runs the native exporters twice per graph. It reads GraphML with NetworkX and DOT with pydot, compares IDs and attributes and checks the exact input digest. Graphviz runs when `dot` is on PATH or supplied with `--dot`. The optional `--ghidra` path enables the Java comparison through the Ghidra queue. The helper independently builds graphs from the same saved sample, invokes the installed exporters and imports the native GraphML with JGraphT schema validation enabled.

On the local arm64 build, Blood 0.0.25 reported zero lint findings. NetworkX, pydot, Graphviz 13.1.2 and Ghidra 12.0.3 passed. Both formats matched the following vertex IDs, names, types, addresses, ranges, entry flags, edge endpoints, kinds, sites, targets and successor indices where present.

| Saved graph | Vertices | Edges |
| --- | ---: | ---: |
| Program | 4 | 3 |
| `_gcd` | 5 | 5 |
| `_clampsum` | 12 | 14 |
| `_main` | 4 | 3 |
| Total matched | 25 | 25 |

No missing or extra vertices or edges. Four unnamed program references were counted as omitted. The comparison covers graph export from shared input. It does not benchmark analysis, Java startup or memory, and does not claim equivalent function discovery.

A PROGRAM XML fixture retained two separately attributed operands and suppressed two project-level mirrors. An edited project exercised renames, namespaced labels, non-ASCII and quoted names, duplicate references, unknown endpoints and malformed records. A 130-block flow and a 4,096-function cycle parsed successfully. The existing SVG checks also passed.
