# Edit and apply data types in the offline workbench

Open a version 1 project with `exsanguinate workbench project.json > project.html`. Open the page locally. The editor uses the declarations, addresses and memory regions saved in the project.

1. Choose **New structure** or open a structure under **Project → Data types** and choose **Edit structure**. A new structure takes a name, category path and byte size. Give each field an offset, a type and an optional name. Use `/byte`, `/word`, `/dword`, `/qword` or a fixed-size project type such as `/wire/Packet`. The form checks field bounds, overlap, duplicate field names and recursive by-value references. Saving an edit keeps the existing category, structure name and size so its references and instances keep their original identities and extents.
2. At a listing address, choose **Apply type**. You can also choose **Apply at address** from a definition. Enter one start address or both endpoints of an inclusive range. Choose **Preview** to see the number of instances and the affected bytes, then choose **Apply type**. The span must fit inside one declared region. The page rejects partial instances and conflicts with recorded instructions, code blocks, function bodies or defined data. An earlier data record in the same region with an unknown size also blocks placement.
3. Follow a **Defined data** link from the address bar, including from inside a multi-byte instance. The record shows the instance address and size. Open its type to view offsets, sizes, field names, comments and nested definitions. The type's **Uses** pane includes the new instances.
4. Use the shared **Undo**, **Redo** and **History** controls. A structure edit or range application occupies one transaction. **Save JSON** writes the standard `data_types` and `defined_data` records in the version 1 project. The ordinary **Open JSON** and `exsanguinate export-xml` accept that file. Bring the original verified byte sidecar to the exporter when exporting initialized memory.

The editor preserves retained member records and their comments and display settings. It keeps existing type definitions, data instances and unrelated project fields in their original order. The range operation appends one defined-data record per instance. The memory bytes stay intact.

## Scope

Creation and editing cover fixed-size, explicit-offset structures of up to 65,536 bytes and 128 fields. An imported member with a recorded byte width and an unresolved field type keeps its offset and type during editing. Variable-sized or overlapping structures, zero-size types, automatic packing or alignment, bitfield editing, pointer construction and archive management are outside this workflow. Fixed-size project enums, unions and aliases with resolvable targets can be inspected and applied. Existing structure identity and total size are fixed. Applied data annotates the offline project. Field-value decoding, decompiler updates, conflict clearing and GZF write-back are outside this workflow.

Placement uses the project's exported `regions` and the recorded code and data. A partial listing can only report the records it carries. One application may create up to 256 instances. The existing shared history limits count those instances toward the 4,096-record cap. The same history is reset when a project is reopened.

## Ghidra 12.0.3 reference

The interaction follows the structure-editor and listing workflows in the Apache-2.0-licensed [Ghidra 12.0.3 source](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build). The workbench uses its own HTML, JavaScript and version 1 transactions. Relevant upstream entry points are [StructureEditorModel](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/compositeeditor/StructureEditorModel.java), [DataPlugin](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/data/DataPlugin.java), [CreateDataCmd](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/cmd/data/CreateDataCmd.java), [CreateDataBackgroundCmd](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/cmd/data/CreateDataBackgroundCmd.java), [DataTypesXmlMgr](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/util/xml/DataTypesXmlMgr.java) and [DefinedDataXmlMgr](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/util/xml/DefinedDataXmlMgr.java). The offline range operation validates the complete selection before applying it and keeps existing code and data.

## Verification

Run these from the repository root with Node, Playwright Chromium and Ghidra 12.0.3 installed. The test uses a self-made PROGRAM XML and an initialized byte sidecar. No desktop session is needed.

```sh
python3 -I harness/build.py --lint
python3 -I harness/desk_check.py build/exsanguinate
node harness/desk_types.mjs build/exsanguinate /Applications/ghidra_12.0.3
```

The browser test checks layout navigation, edits and preservation of imported fields, invalid placements, history, full-width addresses, saved JSON and reopen. It passes the downloaded JSON through the existing XML exporter and importer. A queued headless Ghidra script verifies the resulting structures, four defined instances and their unchanged bytes.

The existing `desk_check.py`, `export_xml_check.py` and `desk_headless.py` checks passed with the lane build. In the optional `desk_headless.py --tree` run, the imported XML tree checks passed and the packed fixture failed at `import-gzf`. Separate clean builds of `1ba4486` and the lane returned the same `DocError.InvalidSpec` for a freshly generated copy of that fixture. Each archived workspace used its own Blood store for the verified comparison.
