# Edit comments and bookmark descriptions in CSV

Use `markup-table` to review a saved project in a UTF-8 CSV editor. It lists every top-level comment and bookmark, including function comments and multiple records with the same address, type and category.

```sh
build/exsanguinate import-xml program.xml > initial.json
build/exsanguinate markup-table export initial.json > annotations.csv
# Edit only the text column. Keep the header and every data row.
build/exsanguinate markup-table apply initial.json annotations.csv > edited.json
build/exsanguinate workbench edited.json > review.html
build/exsanguinate export-xml edited.json > edited.xml
```

You can start with any valid v1 workbench project, including one from `import-gzf`. Always redirect to a fresh path. A shell can truncate an existing destination before the command runs. Check the exit status before using the output. Validation errors go to stderr and produce no project bytes on stdout.

## Editing rules

The header is `id,kind,address,type,category,text,revision`. For comments, `text` holds the comment body. For bookmarks, it holds the description. Clearing a cell sets an empty string and keeps the row. A missing description stays absent until given a nonempty value. Type, address and category are read-only. The command cannot add, delete or move records.

Sort whole rows freely. Keep every ID once. For example, `comment-2` targets the second row in the source comments array, regardless of its position in the CSV. The ordinal is one-based within its kind and stays stable across text edits. It is local to the saved project. The revision binds each ID to the exact source bytes using SHA-256 of the lowercase project SHA-256 hex digest, a slash and the ID. This catches stale tables and accidental ID swaps. It provides no authentication. After a save, including a formatting-only change, export a fresh table before editing again.

Use a text editor or import every column as plain text with formula evaluation disabled. The CSV preserves literal content, including possible formula prefixes, whitespace and embedded line endings. Fields containing commas, quotes, CR or LF need double quotes. Double each quote inside a quoted field. The reader accepts UTF-8 with an optional initial BOM, LF or CRLF records and an optional final line ending. Keep the exact header order. Edited text may include tabs, CR and LF. Other C0 controls, U+FFFE and U+FFFF would be lost in PROGRAM XML and are refused.

## What survives

The importer validates the complete table against the project. It splices only changed JSON strings, or inserts an absent bookmark description. An unchanged table returns all source bytes exactly. Adjacent duplicate annotations, escaped keys, unknown fields, repeated extension members, numeric spellings and whitespace survive. Repeated members that identify the project, its annotation arrays or a target field are ambiguous and fail. Input and output JSON are limited to 16 MiB each. CSV is limited to 128 MiB.

- Labels, references, properties, memory notes, nested metadata and history remain untouched. No CSV identifiers are added to JSON.
- The [workbench](workbench.md) exposes one editable EOL comment per address. A Note bookmark in the Exsanguinate or Sanguinate category becomes an ordinary data record when given a description.
- [PROGRAM XML](xml.md) has its own rules. For example, the exporter joins repeated function comments of one type at the same entry. Keep JSON as the lossless copy. Supply the original byte sidecar on both XML commands when initialized memory matters.
- [Packed program output](gzf-write.md) requires the matching GZF and supported changes to existing inline fields. A valid CSV edit may exceed the packed writer's limits.
- The [comparison tool](transfer.md) assigns annotations to functions through unambiguous body ranges. An annotation outside those ranges can be edited without appearing in a function comparison.

## Verification

```sh
python3 -B harness/markup_table_check.py build/exsanguinate
python3 -B harness/markup_table_check.py build/exsanguinate --ghidra
```

On December 27, 2026, the isolated Blood 0.0.25 build passed 313 tests with zero lint findings. The CLI checks covered a PROGRAM XML round trip, workbench payload and function comparison. A second XML fixture verified that a legacy bookmark property appeared once among three same-address bookmarks. The remaining properties, data types and program tree survived the edit. Python's CSV reader checked the emitted fields. The harness shuffled 512 rows, tested a final-row edit among 100,000 identical comments, checked the size limits and rejected 24 malformed or conflicting tables plus stale projects with empty stdout.

The optional check created a fresh packed program with Ghidra 12.0.3. It changed PRE and EOL comments at one address and a bookmark description, verified the unpacked payload byte for byte and read back the annotations and memory through headless Ghidra. These three edits preserved their UTF-8 byte lengths.

## Attribution

The columns and row distinctions follow Ghidra 12.0.3 [BookmarkTableModel](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/bookmark/BookmarkTableModel.java) and [CommentTableModel](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/commentwindow/CommentTableModel.java), licensed under [Apache 2.0](../../LICENSE-GHIDRA.txt). The CSV format, revision checks and JSON editing are specific to Exsanguinate. Ghidra's desktop Bookmark Manager also supports changing a category. This workflow keeps that part of the bookmark key fixed.
