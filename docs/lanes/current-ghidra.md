# Ghidra 12.2 release compatibility

Build the native CLI, then pass the installed release's `Ghidra` directory to the harness. For the Homebrew installation on the development Mac:

```sh
python3 -I harness/build.py
JAVA_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home \
  python3 -B harness/ghidra_current_check.py build/exsanguinate \
  --ghidra /opt/homebrew/opt/ghidra/libexec/Ghidra
```

The launcher and reference JARs come from that release. The harness uses the JDK selected by `JAVA_HOME` or available on `PATH`, and acquires the repository's Ghidra slot for Java work. Projects, logs, Java classes and synthetic inputs are temporary. The harness uses installed files and makes no downloads. For the 12.0.3 regression, use a compatible JDK and pass that release's `Ghidra` directory.

## Results

On 2026-12-27 the development Mac ran Ghidra 12.2 with OpenJDK 25.0.5.1 and Ghidra 12.0.3 with OpenJDK 21.0.13.1. The same native build was tested against both installations.

| Comparison | Ghidra 12.2 | Ghidra 12.0.3 |
| --- | ---: | ---: |
| Shipped GDTs | 16 | 16 |
| Matching packed DB, table and type reports | 48/48 | 48/48 |
| Main GDT tables and record counts | 277 tables, 1,009,338 records | 277 tables, 1,009,338 records |
| Ordered composite records | 16,002 structures, 804 unions | 16,002 structures, 804 unions |
| Synthetic GZF packed DB and table reports | 2/2 | 2/2 |
| Main tables and records in the synthetic GZF | 54 tables, 3,528 records | 54 tables, 3,526 records |

The GDT comparison matches every reported header field and parameter, every main table name and record count, and every composite row in primary-key order. Composite rows include the name, structure or union kind, length and stored component count, including duplicate names. The Java references use the installed `ItemDeserializer`, `LocalBufferFile`, `DBHandle` and record APIs. The header fields omitted by the public APIs are read from the decompressed file by the existing Java oracle. All 16 GDTs in each installation use composite schema 6. The existing native database and datatype readers passed these checks without changes.

The 128-byte PROGRAM XML fixture reopens in Ghidra both before and after the native round trip. Exsanguinate compares the normalized XML tree and the reimported native JSON. It normalizes hexadecimal addresses, default spans, absent symbol namespaces and empty container sections. The headless post-script checks program records and all 128 initialized bytes through Ghidra's APIs. Ghidra logs an x86 function-purge diagnostic on both fresh XML imports. Each still reports a successful import and reaches the Java verification marker.

The 64-byte packed program checks both `program` and `import-gzf` against the Java fixture oracle. The fixture covers 18 selected metadata fields, 5 RAM symbols, 4 bookmarks, 3 function ranges, 1 entry point, 1,711 RAM references, 1 external link and 1 separately counted register reference. Exsanguinate writes one comment and one bookmark edit into a new GZF. A fresh Ghidra project verifies all comments and bookmarks, the 64 initialized bytes and the presence of the uninitialized block. Exsanguinate also reimports the edited GZF to the expected JSON and verifies the original archive's bytes are unchanged.

## Packed Symbols format

Ghidra 12.0.3 writes Symbols schema 4. Ghidra 12.2 writes schema 5, which appends the sparse four-byte `LibOrdinal` field at column 13. The synthetic 12.2 archive includes a populated ordinal on `demoLibrary`. The reader validates both schema layouts and consumes that field when present. The public JSON preserves the same external-library and reference fields. It has no library-order field.

The Blood decoder follows Ghidra's Apache-2.0-licensed `SymbolDatabaseAdapterV4`, `SymbolDatabaseAdapterV5` and `SparseRecord`. The release-specific adapter is in the installed `Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling-src.zip` under `ghidra/program/database/symbol/`.

## Coverage limits

- The GDT test covers the shipped corpus, database summaries and primary composite rows. Member layouts, other datatype kinds and third-party archives require separate checks.
- The program fixtures use flat x86-64 RAM and turn off automatic analysis. The GZF write check covers the supported comment and bookmark edits. It does not exercise all GZF tables, overlay or segmented spaces, or arbitrary edits.
- Each release reads its own generated programs. This checks the native reader and interchange paths independently with each release. It provides no result for opening a Ghidra 12.2 project in Ghidra 12.0.3.
