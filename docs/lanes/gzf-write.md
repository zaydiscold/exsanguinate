# Save annotation edits in a new Ghidra packed program

Exsanguinate can write a separate GZF containing edited comment text and bookmark descriptions from an imported project. The original program remains untouched.

```sh
build/exsanguinate import-gzf original.gzf > project.json
build/exsanguinate workbench project.json > workbench.html
# Save a copy of the edited project as edited.json
build/exsanguinate export-gzf original.gzf edited.json revised.gzf
build/exsanguinate import-gzf revised.gzf > reopened.json
```

The workbench edits existing end-of-line comments. To change another comment type or a bookmark description, edit its existing `comments[].text` or `bookmarks[].description` value in the project JSON. Every replacement must use the same number of UTF-8 bytes as the original. For example, `second` and `révis` both take six bytes. Keep record order and all other fields unchanged.

## What the writer accepts

- A supported Ghidra 12.0.3 packed program and its matching project, with at least one changed text field. The writer compares all imported project fields after re-reading its proposed output. The JSON may use different object key order, whitespace and string escapes.
- Existing inline comment and bookmark-description fields only. New records, removals, changed categories or addresses, symbol edits, embedded NUL characters, resized strings and edits to indirect records are refused.
- A new output pathname. The writer uses exclusive creation after validating the complete result. It refuses an existing destination, including the input itself.

The writer locates text by database table, row and field. Equal-length updates preserve the page layout, indexes and executable byte storage. The packed stream is recompressed and can have a different file size. The archive keeps its existing comment history. The writer does not append a Ghidra edit-history record or erase old text from history. The project describes imported metadata and does not identify a unique source archive by digest. Keep the original GZF paired with its JSON.

## Verify with Ghidra

```sh
python3 -B harness/gzf_write_check.py build/exsanguinate
```

Ghidra 12.0.3 creates an annotated synthetic program. The harness changes two comments on the same address and two bookmark descriptions, then opens the new file in a fresh Ghidra project with GzfLoader. The second script reads the comments, bookmarks and memory through Ghidra's public APIs. Independently, the harness reconstructs the expected uncompressed payload and compares every byte.

The December 27 run with Blood 0.0.25 passed. Ghidra read all four edits, all 64 initialized bytes matched and the second block remained uninitialized. The full comparison covered 1,130,496 unpacked bytes. Twelve unsupported or malformed projects and two attempts to overwrite existing files were refused.
