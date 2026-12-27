# Local project history

```sh
exsanguinate history save project.json project.history 'Before renaming functions'
exsanguinate history save project.json project.history 'Renamed entry point'
exsanguinate history list project.history
exsanguinate history export project.history 1 before-rename.json
exsanguinate workbench before-rename.json > before-rename.html
```

`save` validates the JSON using the native workbench validator, creates the history directory on the first save, and prints the new version as JSON. Use a dedicated directory per project. The comment may be empty and can contain up to 4,096 UTF-8 bytes. Each snapshot may contain up to 16 MiB. A history can hold up to 10,000 numbered versions.

`list` reports each version's number, comment and original byte count in ascending version order. It verifies the record sequence, checksums and projects before writing any output. `export` verifies the sequence and the selected record, then creates a new file outside the history directory with the exact original JSON bytes, including whitespace and number spelling. An existing destination, including a dangling symlink, causes the export to fail. A bare filename writes into the current directory.

## Ghidra source comparison

In Ghidra 12.0.3, the project check-in task supplies the comment for a version. The Version History panel reads the selected domain file’s history, displays version, date, user and comments, and can launch a selected version as an immutable object. The domain-file API also documents opening a read-only version and saving it as a new domain file. These upstream sources were checked against the installed Ghidra 12.0.3 Project source archive. [CheckInTask.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Framework/Project/src/main/java/ghidra/framework/main/datatree/CheckInTask.java), [VersionHistoryPanel.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Framework/Project/src/main/java/ghidra/framework/main/datatree/VersionHistoryPanel.java), [VersionHistoryTableModel.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Framework/Project/src/main/java/ghidra/framework/main/datatree/VersionHistoryTableModel.java), [DomainFile.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Framework/Project/src/main/java/ghidra/framework/model/DomainFile.java)

Exsanguinate implements the numbered snapshots, comments, history listing and copy-out workflow for its own workbench JSON. Its scope is a local filesystem and full snapshots, with no Ghidra storage compatibility, shared repositories, user/date metadata, checkout, version deletion or merge. The Blood implementation was written from the workflow and uses the existing Exsanguinate validator and Blood filesystem APIs.

## On-disk records

A history stores one immutable `vXXXXXXXX.snapshot` file per version, with an eight-digit lowercase hexadecimal filename and decimal version numbers in the CLI. Each file contains the eight bytes `EXSHIST1`, a little-endian 64-bit version, a little-endian 32-bit comment length, the UTF-8 comment, the untouched project JSON, and a 32-byte SHA-256 digest covering all preceding bytes. The checksummed `.head` file records the highest indexed version so that a missing newest record is detected. The digest detects accidental changes. Anyone with write access to the history directory can replace the records and calculate new digests.

Writers serialize via `.versions.lock`. Snapshot and export publication use an exclusive sibling staging file and an atomic hard link. A complete new record can be read if publication stopped before advancing `.head`. The next successful append catches up the index. History and export destinations require filesystems that support hard links. Temporary files left after an interrupted publication are ignored by history reads. Publication is atomic at the filename level and does not request a durable filesystem flush.

## Verification

```sh
python3 -I harness/history_check.py build/exsanguinate
```

The harness checks the envelope with Python's SHA-256, round-trips differently formatted JSON byte for byte, reopens an export with the workbench command, tests concurrent writers and readers, and verifies refusals for bad JSON, missing versions, corrupted data and conflicting destinations.
