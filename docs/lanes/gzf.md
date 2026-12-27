# Ghidra packed programs

`program` reads a Ghidra 12.0.3 packed program. `import-gzf` adds the fields needed by the Exsanguinate workbench and XML exporter. Both commands run in Blood without starting Java.

```sh
build/exsanguinate program program.gzf
build/exsanguinate import-gzf program.gzf > project.json
build/exsanguinate workbench project.json > workbench.html
build/exsanguinate export-xml project.json > program.xml
```

The reader joins bookmark types to their version 3 tables. It follows symbol parents to recover nested namespaces and function-local labels. It keeps source, primary and pinned state and distinguishes external library symbols from RAM functions. The project language includes the compiler specification recorded in the archive. This matters for x86 programs where the same processor ID can refer to different calling conventions.

Function ranges come from Ghidra's scope address map. Their ends are exclusive in JSON. A reference in a gap between ranges stays in the program-wide list. No control-flow blocks are inferred. The reference reader handles both inline rows and large lists stored in separate tables. It retains operand indices, type IDs, source, primary state, associated symbol IDs, offsets and shifts. Library links appear in XML-compatible markup. Other non-memory references are counted separately. The selected metadata excludes filesystem locations.

## Reproduce the comparison

```sh
python3 -B harness/gzf_annotations.py build/exsanguinate --reopen
```

The harness gives Ghidra's BinaryLoader 64 synthetic bytes, adds annotations and a second RAM segment, and saves a packed program. A Ghidra script records the expected values through the program API. The test compares both native commands against these records. It also renames a function, edits a bookmark, renders a workbench and reimports the exported XML. With `--reopen`, Ghidra independently opens the same GZF using GzfLoader in a fresh project and the test repeats the comparison.

On the development Mac using Ghidra 12.0.3 and Blood 0.0.25, the comparison matched all 18 selected metadata fields, five RAM symbols, four bookmarks, three ranges covering two functions, one entry point, 1,711 RAM references and one external library reference. The reader counted one register reference separately. A single large table supplied 1,705 of the RAM references. Of the 1,711 RAM references, 1,710 belonged to function bodies and one fell in a gap. Both edited items survived the XML round trip, as did the labels and scopes, memory reference endpoints, operand indices, primary and user-defined flags, offset base and external link.

One run on a 47,181-byte archive measured 2.8288 seconds and 303,071,232 bytes peak RSS for a headless project import and TSV export. The native JSON import took 0.0073 seconds and 5,799,936 bytes peak RSS. The harness uses a monotonic clock and macOS `/usr/bin/time -l`. These whole-process observations include different setup and output work. They establish no engine speed ratio.

## Boundaries

- The reader handles flat RAM in supported x86, ARM and AArch64 variants. Segmented and overlay addresses, wrapping ranges and unsupported schemas can cause refusal.
- Saved JSON preserves richer reference metadata than PROGRAM XML can express. Metadata-only XML contains no initialized bytes. The check verifies XML through the native importer. The separate Ghidra reopening checks the original GZF.
- The [separate writer](gzf-write.md) resizes supported inline edits within their existing pages in a new GZF. The reader does not recover instruction bodies or preserve every database table. Workbench JSON is limited to 16 MiB.
