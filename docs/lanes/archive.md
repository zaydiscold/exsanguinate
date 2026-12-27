# Ghidra project archive inspection

Run one of these commands from a built checkout.

```sh
build/exsanguinate archive Demo.gar
build/exsanguinate archive Demo.gpr
build/exsanguinate archive Demo.rep
```

The command writes one JSON object containing the project name, sorted absolute folder paths (including the root and empty folders) and files sorted by logical path. Each file has `path`, `name`, `file_id`, `content_type`, `read_only`, `version`, `length` in bytes and a `metadata` object. The latter holds the saved Ghidra database values. For example, a renamed copy can retain its original Program Name. Executable Location and FSRL may contain private paths. Review output before sharing it.

The reader uses Blood alone. It reads archive members in memory and opens a closed local project through its matching marker and directory. It neither extracts members nor modifies the project. A format error returns 1. Usage and filesystem errors return 2. The reader builds the complete report before printing anything.

## Storage behavior

- For a Ghidra JAR-format archive, require the empty project marker and `JAR_FORMAT`. Check the ZIP32 central directory, corresponding local records and signed data descriptors. Verify the inflated length and CRC of each requested member. Unused members, including backup data, are skipped.
- Decode the version 1 `idata/~index.dat` folder and item records. Replay `~journal.dat` if present, including folder and item additions, moves, deletes and file ID changes. Ignore reserved `.ghidra.` items. The v1 trailer in Ghidra 12.0.3 is constant because each call to `IndexedLocalFileSystem.digest` resets its digest. The reader checks that marker and cross-checks the XML file properties against the index.
- Only eight-digit hexadecimal storage names determine the physical paths. The digits immediately before the final digit select the bucket. Validate the parent, name and file ID, then select the highest numeric `db.N.gbf` in the item's database directory. Read the version 0 `Metadata` table using the existing database reader. An absent table gives an empty metadata object.

## Reproduce the comparison

With Blood, the matching source tree and Ghidra 12.0.3 headless on the local machine, run

```sh
python3 -I harness/build.py --compiler blood-dev-head --lint
python3 -B harness/archive_check.py build/exsanguinate
```

The check acquires the Ghidra slot internally. It creates a temporary project under `build/`, imports a synthetic two-byte x86 program, copies and renames it, sets one copy read-only, moves a folder containing descendants, and deletes a temporary file and folder. The script records the public DomainFolder and DomainFile results and calls Ghidra's ArchiveTask for a snapshot with a live journal and another after a clean close. A final independent headless read collects the comparison output without creating another archive. The test normalizes ordering and compares every JSON value, then removes the temporary directory.

On 2026-12-27, Blood 0.0.25 and Ghidra 12.0.3 agreed on **4/4 folders, 3/3 program files and 81/81 metadata pairs** for each of the four original inputs. All file fields matched, with zero missing or extra rows. Both archive and local inputs retained their original sizes and modification times. The live journal contained all seven supported operations.

| Input and reader | Wall time reported by `/usr/bin/time -l` | Peak RSS in bytes |
| --- | ---: | ---: |
| Local project, Ghidra headless and JSON script | 2.22 s | 193,789,952 |
| Local marker, native | 0.00 s | 3,555,328 |
| Local directory, native | 0.00 s | 3,555,328 |
| Clean archive, native | 0.00 s | 3,866,624 |
| Journaled archive, native | 0.00 s | 3,866,624 |

These are single process runs, including startup. The native runs were below timer resolution. The Ghidra script wrote a file and the native command wrote to a pipe. Ghidra read the local project directly, so the archive timings have no equivalent Ghidra restore measurement. No speed ratio is inferred.

Four additional derived checks passed for stored ZIP entries with Windows separators and CRLF indexes, an empty tree, a second storage bucket with a hidden item, and numeric database version selection. The harness rejected 22 malformed or unsupported inputs without printing a partial report, including corrupt CRCs, truncated data, duplicate normalized members, inconsistent properties, unsupported versioned storage, a locked project and a symlinked bucket.

## Boundaries and next work

1. The reader covers private indexed projects with explicit parent folders, a local marker and an empty versioned index. It rejects populated versioned stores, checkouts and non-database items. Shared repositories, links, legacy indexes and recovery from backups need separate support.
2. The archive path accepts contiguous, in-order, single-disk ZIP32 records with stored or raw DEFLATE data, including the signed descriptors Ghidra writes. ZIP64, encryption, other compression methods and multi-volume archives are unsupported. A streaming reader would permit larger archives and databases.
3. The reader exposes saved database metadata. It does not open programs for analysis or rebuild missing metadata. Additional Ghidra releases and database layouts need independent comparison.

Limits include 128 MiB per archive or selected database, 512 MiB total selected database bytes, 2 MiB per index, 1 MiB per journal, 64 KiB per property file, 8,192 folders and 8,192 files per index, and a 16 MiB report budget. Use a closed, stable local project. The lock check does not acquire a snapshot.
