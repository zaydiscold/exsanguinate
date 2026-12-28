# PDB metadata inspection

Run `exsanguinate pdb FILE.pdb` to read a Microsoft MSF 7.00 Program Database and print one JSON document. The input must be a regular file of at most 64 MiB. Invalid input and unsupported variants return status 2 with a diagnostic on stderr and no JSON.

- `format`, `block_size`, and `block_count` describe the container. `streams` gives byte sizes by stream index. A missing stream is `null`, and an empty stream is `0`.
- `info` gives the PDB version, signature, age, GUID, named stream indices, and raw feature codes. The GUID uses standard lowercase text. The command lists named streams without opening their payloads.
- `dbi` gives the debug information version, age, and numeric COFF machine ID. Each module includes its zero-based index, name, object file, debug stream index or `null`, and source paths in file table order. It reports the stored path spelling.
- `tpi` gives the type format version, the half-open range of type indices, and the total record byte count. Each record includes its index, numeric CodeView leaf, kind, and stored `length` excluding the two-byte length prefix.

The reader decodes type references and flags for modifiers, pointers, and procedures, plus argument lists, aggregates, aliases, arrays, and bitfields. Field lists decode data members, enumerators, and continuation indices. Numeric values use the signedness of their encoded CodeView leaf. An unrecognized top-level record retains its index, leaf, and length with `kind: "unknown"`. An unrecognized field list member ends that list's decoding and appears as `unsupported_member_leaf` alongside any decoded prefix. Member records lack individual lengths, so the reader cannot skip an unknown member to resume the list.

The reader supports MSF blocks of 512, 1024, 2048, 4096, or 8192 bytes, with a directory block map that fits in one block. It requires a GUID-based Info stream, a DBI header from version 19990903 onward, TPI version 20040203, and UTF-8 metadata names. The command refuses FASTLINK and `LF_TYPESERVER2`. It leaves symbols, line tables, IPI, type resolution, and project import outside inspection scope.

The format references are the Ghidra 12.0.3 `PDB-src.zip` under `Ghidra/Features/PDB/lib/`, especially the MSF 7 stream readers, `Pdb700`, `NameTable`, `PdbNewDebugInfo`, `PdbDebugInfo`, `TypeProgramInterface800`, `Numeric`, and the corresponding CodeView leaf readers.

Run the independent check with a local `clang`, `lld-link`, and `llvm-pdbutil`. The harness also accepts `PDB_CLANG`, `PDB_LLD_LINK`, and `PDB_LLVM_PDBUTIL` overrides.

```sh
python3 -I harness/pdb_check.py build/exsanguinate
```

The harness generates and compiles its own Windows C fixtures for x86-64 and ARM64 with 4096-byte and 8192-byte blocks, respectively. It compares container sizes, Info identity and named streams, module names and source lists, every TPI record boundary, and the decoded fields emitted by these fixtures against `llvm-pdbutil`. It mutates copies to check diagnostic behavior, type decoding with unsupported leaves, absent versus empty streams, and reassembly of noncontiguous stream blocks.
