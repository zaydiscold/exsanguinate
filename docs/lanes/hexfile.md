# Intel HEX and Motorola S-record interchange

```sh
python3 -I harness/build.py
build/exsanguinate import-hex sample.hex sample.bytes > sample.json
build/exsanguinate export-xml sample.json sample.bytes > sample.xml
python3 -B harness/hexfile_check.py build/exsanguinate --ghidra
```

Use a fresh sidecar path. The importer validates the complete input before exclusive creation. The shell opens redirected JSON separately. Edit project metadata in JSON and keep the original bytes for digest verification. No processor or byte order is inferred. The lowest mapped address becomes the image base.

The native reader adapts Ghidra's IntelHexRecordReader, IntelHexRecord, IntelHexMemImage, IntelHexLoader and MotorolaHexLoader. Intel types 00–05 include segment and linear bases, with linear entry taking precedence over flattened CS:IP. S0 is skipped after validation, S1–3 select address width, S5/6 check data record counts and S7–9 preserve start addresses. Adjacent addresses coalesce after sorting. Gaps consume no bytes.

## Synthetic comparison on 2026-12-27

Ghidra 12.0.3 headless, x86:LE:32:default, analysis disabled. HexRows.java reads initialized blocks and external entries. The check also edits the project name, exports XML, reimports with the explicit sidecar and compares bytes, mappings, digest and entry. Omit --ghidra for the native check alone.

| Loader | Matched addresses and bytes | Ghidra entry | Native entry |
| --- | --- | --- | --- |
| Intel | 4112=414243, 131104=4445 | 131104 | 131104 |
| Motorola | 16=414243, 131104=4445, 16777216=46 | none | 16 |

Five of five blocks and eleven of eleven bytes matched, with zero missing or extra blocks. MotorolaHexLoader stops at the termination record without exposing its start. Eight malformed cases failed before sidecar creation. Existing sidecars survived repeat imports.

One local /usr/bin/time -l run wrapping import-hex and, inside the queue, analyzeHeadless on those same files measured native wall time below displayed precision (0.00 s) and 2,686,976 bytes peak RSS for each. Headless took 3.00 s and 364,888,064 bytes for Intel, 3.18 s and 389,808,128 bytes for Motorola. These tiny runs include startup and different output work. They do not measure throughput.

## Boundaries

- Only flat 32-bit byte addresses. No wrap, overlays, overlapping records or extra spaces after EOF. Termination is optional. Extended base boundaries inside adjacent data are merged.
- Bad checksums are fatal. Ghidra warns for Intel and reads the Motorola checksum without comparing it. Malformed lines fail the entire import.
- Input and JSON each have a 16 MiB ceiling, with up to 1,048,576 nonempty records and 65,536 disjoint runs. No device-specific memory permissions or language selection.
