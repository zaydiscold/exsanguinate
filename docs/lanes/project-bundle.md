# Transport an Exsanguinate batch collection

```sh
build/exsanguinate bundle pack build/collection build/project.bundle
build/exsanguinate bundle unpack build/project.bundle build/restored
```

Pack a collection made by `batch process`, `batch script` or `batch import`. Open
`build/restored/index.html` to browse the restored projects offline. Unpack
needs only the bundle and Exsanguinate. The original inputs and processor
catalog are unnecessary.

Each successful row keeps its original number and exact saved snapshot bytes,
including whitespace, edits and annotations. Failed rows keep their number,
input label and error. Unpack recomputes summary counts from the snapshots
and generates the manager, workbench pages and index with the current batch
renderer. Existing HTML, extra files and other index fields are outside the
bundle. The HTML pages contain the built-in scripts and embed project data
as base64. Packing and unpacking treat snapshot contents as data.

## Format and filesystem behavior

Version 1 is little-endian and uncompressed. The eight-byte magic
`EXSBNDL1` is followed by a 32-bit mode (1 for process, 2 for import, 3 for script) and
a 32-bit row count. Each row starts with three 32-bit byte lengths for its
UTF-8 input label, snapshot and UTF-8 error, followed by those fields in
that order. Exactly one of the snapshot and error is present. A 32-byte
SHA-256 digest covers every preceding byte and terminates the file. The
digest detects corruption. Anyone who changes a bundle can compute a
fresh digest.

The limits are 64 MiB for a bundle, 256 rows, 16 MiB per snapshot, 16 MiB
for the batch index and 4,096 UTF-8 bytes each for labels and errors. A
collection must contain at least one saved snapshot. Unpack reads the
bundle and renders the pages in memory before creating the destination.

Use a stable source collection and an existing, trusted destination
parent. Input files must be regular files, with final-component symlinks
refused. Both destinations must be new. Pack publishes the completed
file with exclusive creation through a same-directory hard link. Unpack
creates a private directory (0700 on POSIX, subject to the umask) and
creates files exclusively. Archive data supplies no output paths.
Unpack chooses `index.json`, `index.html`, and `N.json` and `N.html`
for successful rows. If a write fails, unpack attempts to remove the
files and directory it created. An interrupted unpack can leave a
partially written directory.

Exit 0 means the operation completed. Exit 1 indicates an invalid or
unsupported collection, bundle or snapshot. Exit 2 indicates invalid
usage or a filesystem failure, including rejected file type, a bounded
read failure or an existing destination.

Bundles are specific to Exsanguinate. Ghidra's Project Archive (.gar)
carries Ghidra project storage and can restore that storage into Ghidra.
This command carries the saved Exsanguinate snapshots and batch display
metadata. Its scope excludes Ghidra project databases, folder hierarchies,
checkout or version history, scripts, and separate source executables.
Bundles are unencrypted and can contain original paths, program data and
annotations.

## Verification

With `bundle` registered in the main CLI dispatcher, build and run the check.

```sh
python3 -I harness/build.py
python3 -B harness/project_bundle_check.py build/exsanguinate
python3 -B harness/project_bundle_check.py build/exsanguinate \
  --processors /Applications/ghidra_12.0.3/Ghidra/Processors
```

The native check restores a mixed batch containing two valid snapshots
and a failed input after deleting the original inputs and collection.
It checks byte identity, the edited snapshot's refreshed summary,
the original row numbers, the workbench payloads and script hashes,
and deterministic re-packing. It also checks refusal of overwrite,
unsafe index filenames, invalid framing, malformed snapshots,
oversized inputs, symlinks and nonregular files. On POSIX it forces short
writes during packing and unpacking and checks cleanup. The optional
processor check imports tiny local x86-64 and AArch64 ELF samples and
compares all six restored batch artifacts byte for byte. It uses the
installed processor data without starting Ghidra or running the samples.

Bundle implementation reuses the Exsanguinate batch renderer, workbench
validator and exclusive publication helper from snapshot history.
