# Static ar libraries

```sh
exsanguinate library ARCHIVE.a
exsanguinate library export ARCHIVE.a MEMBER_ID NEW_FILE
```

The listing prints one JSON object with `format`, `members`, `tables`, and
`symbols`. Ordinary members retain archive order and receive zero-based IDs
for export. This keeps entries with the same name individually addressable.
Each row includes the name, the byte offsets of the header and payload, the
payload size, the stored size, and the timestamp, UID, GID, and mode fields.
Blank numeric metadata is `null`. Mode is decoded from octal to a JSON number.
For BSD inline names, the payload excludes the inline name and its padding.
Names that contain invalid UTF-8 are displayed with replacement characters.

The command reads GNU short names and `//` long names and BSD `#1/N` inline
names. It parses the GNU `/` and `/SYM64/` symbol indexes and the BSD
`__.SYMDEF` and `__.SYMDEF_64` indexes, including sorted variants and both
BSD byte orders. Index rows preserve the table's order and refer to ordinary
members by ID and header offset. An archive without an index has an empty
`symbols` array.

Export copies the selected member's exact payload bytes into the single
caller-specified path. It creates a private file and publishes it without
replacing a file or symlink at the destination. An archive-controlled name
never becomes a filesystem path. A thin archive is rejected as soon as its
magic is recognized, before any member path can be read. The input is a
regular file opened without following a final-component symlink.

Input is capped at 128 MiB, the index at 250,000 symbols and 16 MiB of decoded
symbol names, and the JSON report at 32 MiB. The shared ar parser also bounds
the number of member headers and total member-name bytes. The command
handles ordinary embedded members and returns their bytes without decoding
their object format. Microsoft COFF dual linker tables and thin archives
are outside this command's supported formats.

## Reference and verification

Ghidra's FileFormats `CoffArchiveFileSystem` uses `CoffArchiveHeader` and
`CoffArchiveMemberHeader` to read archive metadata and expose bounded member
payloads. The native command uses the existing Blood ar parser for member
headers and names, with a separate GNU/BSD symbol-index reader.

```sh
python3 -I harness/library_check.py build/exsanguinate
```

The regression compiles synthetic ELF and Mach-O objects and packages them
with `llvm-ar` in GNU, BSD, and Darwin formats. It checks member names and
order with `llvm-ar t`, export bytes with `llvm-ar p` and the original objects,
and symbol ownership with `llvm-nm --print-armap`. Separate byte fixtures check
both index widths, both BSD byte orders, odd member padding, duplicate
member names, corrupt tables, thin archives, and destinations that already
exist.
