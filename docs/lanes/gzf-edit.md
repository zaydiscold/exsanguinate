# Add and remove comments in a new Ghidra packed program

Use `--edit-comments` when the edited JSON contains the **complete desired comment list**. Omitting a comment removes it. An empty string keeps a comment, and an empty array clears the table. Without this flag, the [original writer](gzf-write.md) continues to require the same fields in the same order.

```sh
build/exsanguinate import-gzf original.gzf > original.json
# Copy original.json to edited.json and change comments as described below.
build/exsanguinate export-gzf original.gzf edited.json revised.gzf --edit-comments
build/exsanguinate import-gzf revised.gzf > reopened.json
```

Use a fresh output path. The command checks the entire project by reading its own generated archive before creating the file. Keep the original archive paired with its JSON. The project fields do not uniquely identify every byte of an archive.

## Editing the array

Each entry has the same four fields as an imported comment. For a block with `start_key` of `0x2000000000000000` and `start` of `0x140000000`, these entries add two comments 24 bytes into the block.

```json
[
  {"address_key":"0x2000000000000018","address":"0x140000018","type":"EOL","text":"first line"},
  {"address_key":"0x2000000000000018","address":"0x140000018","type":"PRE","text":"before this item"}
]
```

- At an existing address, copy the key and address from another comment there. For a new address add the byte offset to both values from the same memory block. Keep the key at 16 lowercase hex digits following `0x`. Use unpadded lowercase hex for the address.
- Sort by numeric key, then by `EOL`, `PRE`, `POST`, `PLATE`, `REPEATABLE`. A key can have at most one of each type. Delete one entry to remove that field. Removing the last field at an address deletes its database row.
- Keep all other project fields unchanged except for supported inline bookmark description edits. Adding or deleting bookmarks would require updating their secondary indexes.
- The command rejects no-ops, duplicate or unordered entries, embedded NULs, unmapped keys and mismatched addresses. The writer supports relocatable RAM keys in the starting address-map segment of each block. An offset must stay inside the block and cannot carry out of the low 32 key bits.

## Storage and scope

The [column encoder](../../source/apps/sang/gzf_write_comments.blood) groups the five nullable UTF-8 fields per address. The [table writer](../../source/apps/sang/gzf_write_tree.blood) rebuilds the existing unindexed version 1 Comments table. It updates the catalog root, record count and maximum key, retaining the historical high key on deletion. It packs records from the end of each leaf, rebuilds sibling links and writes each child's minimum key into the parent. Empty tables have no root. A later insertion creates one.

The writer reuses the table's own pages, appends missing blocks and clears surplus pages before linking them into the database free list. It leaves existing free pages alone, so repeated growth after deletion can increase file size. Recompression and page placement can differ after restoring the original project. Comment history stays intact and can contain prior text. This operation does not create history entries or securely erase old annotations.

On 16,384-byte blocks a row has 20 bytes of length fields and up to 4,058 bytes of text inline. Larger rows use a direct overflow buffer through 16,374 total bytes. Longer rows use an index and one or more data buffers carrying up to 16,378 bytes each. Limits include a root with at most one level of leaf children, one overflow index per row, inline catalog records, a 16 MiB JSON project and a 128 MiB unpacked database. Use supported, intact Ghidra 12.0.3 programs with an existing Comments table.

## Verification

```sh
export PATH="/Applications/ghidra_12.0.3/support:$PATH"
python3 -I harness/build.py --lint
python3 -B harness/gzf_edit_check.py build/exsanguinate
python3 -B harness/gzf_write_check.py build/exsanguinate
```

The [structural checks](../../harness/gzf_edit_check.py) generate synthetic programs in temporary directories. A Python reader checks the catalog, key order, leaf links, exact serialized records, overflow data, free chain and unchanged bytes outside the comment changes. A separate mixed case edits bookmark text as well. Ghidra opens each new archive in a fresh project with analysis disabled. The scripts compare every comment and bookmark and check both memory blocks. The [database check](../../harness/gzf_edit_script/SangGzfEditCheck.java) also runs Ghidra's consistency checks and inserts and deletes another comment in the temporary project.

### Observed on December 27, 2026

Blood 0.0.25 produced a release build with zero lint findings. Ghidra 12.0.3 reopened a 144-row table with 147 comments across three leaves. Seven rows used overflow storage, including a 32,757-byte row split across three data pages. The database grew by 19 blocks to 1,441,792 bytes. Collapsing it to five rows returned all 19 blocks to the free list. Clearing the table released its last page. Restoring the two original comments allocated a fresh leaf. Ghidra passed the database consistency and subsequent edit checks for all four archives.

The fifth archive combined a structural comment edit and an inline bookmark description edit. Ghidra verified 94 comments and six bookmarks. All 18 refusal cases preserved their inputs and left no new output, including a mismatched parent key with a valid archive checksum, an out-of-block address, missing opt-in, unsupported changes and both overwrite attempts. The existing inline writer suite also passed.
