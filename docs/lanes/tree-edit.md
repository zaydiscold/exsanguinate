# Program tree organization

```text
exsanguinate tree list PROJECT.json
exsanguinate tree rename PROJECT.json /TREE/PATH NEW_NAME
exsanguinate tree move PROJECT.json /TREE/PATH /TREE/DEST_FOLDER
exsanguinate tree mkdir PROJECT.json /TREE/DEST_FOLDER NAME
```

`list` prints the project's `program_trees` array in saved order. Projects without saved trees return `[]`. Each tree has a name and optional children. Folders contain groups, and fragments contain address ranges with inclusive endpoints.

Paths start at the tree name and match case exactly. Use `~1` for a slash in a path segment and `~0` for a tilde. Quote arguments containing spaces or shell metacharacters. Supply new names as plain text, with no path escaping. A tree root can be the destination of a move or a new folder.

```sh
build/exsanguinate tree mkdir project.json '/Program Tree' Review > folders.json
build/exsanguinate tree move folders.json '/Program Tree/.data' '/Program Tree/Review' > organized.json
build/exsanguinate tree rename organized.json '/Program Tree/Review/.data' 'Reviewed data' > reviewed.json
build/exsanguinate workbench reviewed.json > reviewed.html
```

An edit prints the complete v1 project with untouched JSON values preserved, including unknown top-level fields and their numeric spelling. Moves append the group to the destination's children and retain all descendants and address ranges. A same-name rename or same-parent move returns the original project. Use a distinct filename for shell redirection on each edit.

The command reports conflicts, invalid paths, attempts to move into a fragment or a descendant, and malformed tree records before emitting JSON. Folder and fragment names share a namespace within each tree. Moves stay within one tree. Edits require a single-parent tree with disjoint address ranges. Ghidra can store one group under multiple parents, represented by repeated group names in PROGRAM XML. Such trees can be listed. The command limits projects to 16 MiB and the hierarchy to the PROGRAM XML interchange depth.

## Verification

```sh
python3 -I harness/build.py
python3 -B harness/tree_edit_check.py build/exsanguinate --workbench \
  --headless /Applications/ghidra_12.0.3/support/analyzeHeadless
```

The check creates a 32-byte sidecar and synthetic PROGRAM XML with two trees. It exercises successful edits, invalid names and paths, name and range conflicts, cycles, excessive depth, missing trees and preservation of unknown JSON values. It checks that each rejected operation leaves its input byte-for-byte intact and writes no stdout. The exported XML imports back to the same edited project.

With `--workbench`, offline Chromium expands the edited hierarchy, inspects both disjoint ranges and saves the project through the workbench. The downloaded JSON matches the edited project. With `--headless`, Ghidra runs the same edits through `ProgramModule` and `ProgramFragment` APIs in one project and imports the native edited XML in another. Both scripts check child order, the empty source folder, the moved subtree and the second tree. Both produce this state for the moved fragment.

```text
Layout/Archive/Staging & café/Sparse=1000-1002,1010-1013
```

The comparison used Ghidra 12.0.3 and the pinned Blood `2be9cb62` build. Group editing applies to saved JSON. Ghidra project database editing, range reassignment, shared-group editing and tree creation or deletion are outside this subset.

A third Ghidra import gives the memory block the same name as the moved fragment. Ghidra starts the tree with a block-named fragment at the root and reuses it under the requested folder. The imported fragment then appears in both places with the same two ranges. The native JSON and native XML round trip retain the single requested placement.
