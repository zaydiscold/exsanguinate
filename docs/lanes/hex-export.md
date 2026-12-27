# Export Intel HEX and Motorola S-record

```sh
build/exsanguinate export-hex project.json project.bytes intel > program.hex
build/exsanguinate export-hex project.json project.bytes srec > program.srec
python3 -B harness/hex_export_check.py build/exsanguinate --ghidra
```

The command takes an Exsanguinate v1 project and an explicit memory sidecar. It checks the
sidecar's SHA-256 against the project's `sidecar_sha256` and validates the flat address
ranges and file offsets before writing stdout. It emits initialized bytes in address order.
Uninitialized addresses remain gaps, including holes within a region. Unreferenced bytes in
the sidecar are skipped. Text formats carry byte addresses and at most one start address.
Project labels, instructions, permissions and other metadata stay in the project.

Intel output uses up to 16 bytes per data record. A record stops before a hole or a 64 KiB
boundary. Type 04 records change the high address bits, type 05 carries a supplied start
address, and type 01 marks EOF. Motorola output selects S1, S2 or S3 using the highest
initialized or entry address, writes an S5 or S6 data count, and uses a matching S9, S8 or
S7 termination record when a start is provided. With no start, Motorola output ends
after the count record to keep the start unspecified.

The command rejects overlapping regions or initialized chunks, duplicate JSON keys in
the project root or memory maps, invalid sidecar ranges, overlays and mapped blocks, an
empty initialized image, addresses outside the 32-bit flat space, and multiple or
conflicting starts. Project and sidecar reads are bounded at 64 MiB each. Output is
limited to 16 MiB, 1,048,576 data records and 65,536 initialized runs, matching the
native importer's limits.

## Reference and synthetic verification

The installed Ghidra 12.0.3 `Base-src.zip` includes `IntelHexExporter.java`,
`IntelHexRecordWriter.java`, `IntelHexRecord.java` and `MotorolaHexLoader.java`
under `ghidra/app/util` (Apache-2.0). The Intel exporter and record classes informed
the record sizes, extended addressing and checksum layout. The installed source
archives contain a Motorola loader. Its S1–S3 parsing informed the Motorola check.

The independent harness checks emitted record lengths, checksums, starts, counts and
payload addresses. It reimports each stream with `import-hex` and checks address runs,
packed bytes and the sidecar digest. The synthetic cases include 64 KiB rollover, the
highest 32-bit byte address, out-of-order mappings, all three Motorola widths, S6
counts, and zero or absent starts.

On 2026-12-27, both Ghidra 12.0.3 loaders reproduced three initialized runs with a
total of 54 bytes in a headless x86:LE:32:default project with analysis disabled. Ghidra's
Intel loader registered start `0x10024`. The Motorola stream carried the same start,
which native reimport recovered. Ghidra's Motorola loader exposed no external entry.

The same Intel fixture was re-exported with Ghidra's installed `IntelHexExporter`.
Its writer accumulated bytes across a gap within one 64 KiB bank and shifted eight
bytes from `0x10024` to `0x10018`. The native export produced separate records at the
gap and both native and Ghidra reimport reproduced the original addresses.
