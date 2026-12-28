# Edit type metadata in a new Ghidra archive

Use `types` to find the exact path and the stored field ordinal. Each `edit-gdt` command changes one value and creates a new file. To combine edits, pass the last output as the next input.

```sh
build/exsanguinate types original.gdt /lab/types/Sample
build/exsanguinate edit-gdt original.gdt described.gdt /lab/types/Sample --description "Sensor sample"
build/exsanguinate edit-gdt described.gdt named.gdt /lab/types/Sample --field-name 1 measured_uV
build/exsanguinate edit-gdt named.gdt revised.gdt /lab/types/Sample --field-comment 1 "Reading in microvolts"
build/exsanguinate types revised.gdt /lab/types/Sample
```

The path must identify a single structure or union. A root type uses a path such as `/Gapped`. Ordinals start at zero and may skip undefined fields. Use the `ordinal` in the member listing, since the list position and byte offset can differ. Pass an empty string to clear a description or comment. Field names must be nonempty and unique within the composite, with no whitespace or ASCII control characters.

## What changes

The [native editor](../../source/apps/sang/gdt_edit.blood) resolves the category, composite key and optional member ordinal. It replaces one unindexed UTF-8 string and uses the [packed database leaf writer](../../source/apps/sang/gzf_write_leaf.blood) to adjust the record offsets on that page. It checks the packed result by reading the requested value and key back before creating the destination exclusively. Existing destinations, including the original and links to it, are refused.

The copy retains the archive and type IDs, change timestamps, packing, type references and field layout. Keep the original for recovery. The copy shares its identity with the source, so these edits do not establish a new synchronization history.

The editor accepts packed archives with version 5 or 6 composite records and version 0 categories. Field edits require version 0 component records. The source and unpacked image are each limited to 128 MiB. The changed record must be inline and fit its current leaf. The command refuses unchanged values, missing or ambiguous targets, renames of zero-width bit fields, indirect target records and edits requiring a larger leaf or another page. It cannot rename types, change layouts or add and remove members.

## Reproduce the check

```sh
python3 -I harness/build.py --lint
PATH=/Applications/ghidra_12.0.3/support:$PATH python3 -IB harness/gdt_edit_check.py build/exsanguinate
```

The [check](../../harness/gdt_edit_check.py) runs a [headless Java fixture](../../harness/gdt_edit_script/GdtEditFixture.java) through the Ghidra slot queue. It creates a synthetic archive, applies sequential edits, then reopens the original and each copy through Ghidra's read-only file type manager. It compares every composite and defined member, including duplicate type names in different categories, a union, pointers, bit fields, undefined gaps and 300 neighboring structures. Python independently reconstructs the expected leaf in key order and compares the entire unpacked image for every edit.

On December 27, 2026, Blood 0.0.25 and Ghidra 12.0.3 passed 12 edits with 305 composites per archive and 4,915,200 unpacked bytes checked across the copies. The fixture filled the last six bytes of a dense leaf and reached the 4,078-byte inline record limit on another. The 34 refusals included one byte beyond each limit, invalid ordinals, conflicting names, malformed and ambiguous records, an incorrect content type, a broken checksum and overwrite attempts. The original bytes and modification time stayed unchanged. This run exercised the current version 6 composite schema.

Record layouts and index selection follow Ghidra 12.0.3 `CompositeDBAdapterV5V6`, `ComponentDBAdapterV0` and `VarRecNode` under the [Apache License 2.0](../../LICENSE-GHIDRA.txt).
