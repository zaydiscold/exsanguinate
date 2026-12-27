# Save annotation edits in a new Ghidra packed program

Exsanguinate writes a separate GZF with edited comment text and bookmark descriptions. Replacements can be shorter or longer when they fit in the original database pages. The source file remains untouched.

```sh
build/exsanguinate import-gzf original.gzf > project.json
build/exsanguinate workbench project.json > workbench.html
# Save the edited project as edited.json
build/exsanguinate export-gzf original.gzf edited.json revised.gzf
build/exsanguinate import-gzf revised.gzf > reopened.json
```

The workbench edits existing end-of-line comments. For other comment types and bookmark descriptions, change the existing `comments[].text` or `bookmarks[].description` values in the JSON. Keep the arrays in their original order and leave the other fields unchanged. An empty string keeps the field present.

To reverse the edits, export the saved original project against the revised GZF to a third path.

```sh
build/exsanguinate export-gzf revised.gzf project.json restored.gzf
```

This restores the imported values. Recompression and unused page bytes can differ. Keep the original GZF paired with its JSON. The imported metadata alone does not uniquely identify the source archive.

## Limits

- Supply a supported Ghidra 12.0.3 packed program and at least one changed field. The writer checks the entire reimported project against the request before creating the output. JSON object key order, whitespace and string escapes may differ.
- Each changed record must remain inline. Ghidra's `VarRecNode` reserves space for four records in a leaf. The maximum record length is `floor((buffer_size - 13) / 4) - 13` bytes. On the verified 16,384-byte blocks, the buffer has 16,379 bytes and the record limit is 4,078 bytes. A comment row includes five four-byte length fields and all its comment text. A bookmark row includes 16 bytes plus its category and description. Text sizes are measured in UTF-8 bytes.
- Changes on one leaf share its free space. A shorter field can make room for a longer one on that leaf. Space on another page cannot help. The writer refuses edits requiring a split, a new page, or changes to a chained record.
- Keep existing records, addresses, categories and symbols. Additions, deletions, embedded NULs and unrelated changes are refused. Supply a fresh output path. Exclusive creation protects existing files, including the input.

The [writer](../../source/apps/sang/gzf_write.blood) locates each field by table, row and position. It [rebuilds only affected leaves](../../source/apps/sang/gzf_write_leaf.blood), updates record offsets and text lengths, and clears newly freed record space. Keys, flags, unchanged records, indexes, executable bytes and existing comment history are retained. No edit-history entry is added. Previous text can remain in history.

## Verify with Ghidra

```sh
python3 -B harness/gzf_write_check.py build/exsanguinate
```

The [check](../../harness/gzf_write_check.py) uses Ghidra to create two synthetic programs. It opens each result through GzfLoader in a fresh project and reads back every comment, bookmark and memory block. A separate [Python check](../../harness/gzf_write_payload.py) reconstructs the expected unpacked database in key order and compares every byte.

The December 27 run used Blood 0.0.25 at `2be9cb629007` and Ghidra 12.0.3. The equal-length control covered 1,130,496 unpacked bytes. The dense project had 93 comments, six bookmarks and 1,163,264 unpacked bytes. Ghidra reopened both the resized and restored files. All 64 initialized bytes matched and the second block stayed uninitialized.

The dense run filled one page's final 255 bytes and reached the exact 4,078-byte limit for both a comment and a bookmark. An extra byte in each of these three cases was refused. The writer also refused both indirect edits, 12 unsupported or malformed projects and two overwrite attempts. No failed edit left a new output file.
