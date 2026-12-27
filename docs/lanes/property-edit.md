# Editing saved program properties

Use an Exsanguinate v1 JSON project. An XML import with a sidecar gives you a project you can send back to Ghidra with its memory bytes intact.

```sh
build/exsanguinate import-xml input.xml input.bytes > before.json
build/exsanguinate properties list before.json
build/exsanguinate properties get before.json global Sample.caption
build/exsanguinate properties get before.json 0x0 Sample.caption
build/exsanguinate properties set before.json after.json \
    global Sample.caption 'edited option' 0x0 Sample.caption 'first byte' \
    global Sample.enabled false 0x11 count -37
build/exsanguinate export-xml after.json input.bytes > returned.xml
```

The examples use the fixture names in the headless check. Keep the original sidecar beside the returned XML. Omit the sidecar only for metadata-only export. The editor reads the specified project alone.

## Identity and value rules

`list` prints the saved JSON array in source order, or `[]` when the project has no properties. `get` prints one JSON object. A missing address means a global option. A supplied address selects a user property map, including address zero. Names are case sensitive. Addresses are flat hexadecimal offsets, with optional `ram:` and `0x` prefixes. For example, `10` and `ram:0x0010` select the same offset. A map must have the same type at every address.

`set` takes one or more triples of scope, name and replacement value. It edits existing values only. The command retains the type attribute, even its original case. It accepts the following replacements.

| Existing type | Address map | Global option | Accepted input |
| --- | --- | --- | --- |
| string | Yes | Yes | XML text, including an empty string |
| int | Yes | Yes | Signed 32-bit integer |
| long | Yes | Yes | Signed 64-bit integer |
| bool | No | Yes | y, n, true or false, ignoring case |
| date | No | Yes | Signed 64-bit milliseconds since the Unix epoch |

Integer inputs use decimal or lowercase `0x` followed by hexadecimal digits, with an optional leading minus. Range checks prevent narrowing or wrapping. Values remain JSON strings. Global edits require a category and option separated by a dot. Additional components such as `Sample.nested.limit` belong to the option name. Empty components are excluded.

A void map records presence without a value. Missing values, missing types, doubles, floats, files, custom objects and other unsupported types are read-only. No option is instantiated and no path stored in a property is followed. Imported legacy address bookmarks already live in the project's bookmarks collection. Adding, deleting and changing the type of a property are outside this command.

## Saving a batch

Use a new destination on a filesystem that supports hard links. The editor validates the v1 marker, functions array, JSON syntax, property fields, scopes and requested edits before publishing. It rejects duplicate root or property fields, duplicate normalized keys, repeated requests, missing targets and conflicting map types. It preserves the bytes outside the edited JSON string tokens, including whitespace, numeric spellings, option payloads and program trees. The input must be a regular file and the final path component cannot be a symlink. The workbench's 16 MiB limit applies to input and result.

The writer closes a private sibling file before linking it at the requested name. Only one writer can publish there. Existing destinations, including symlinks, remain intact. Successful writes are silent. Invalid data or edits exit with status 1. Usage and filesystem errors exit with status 2. Atomic publication gives readers a complete file. Power-loss durability, automatic cleanup after process termination, concurrent in-place input changes and the semantics of unrelated project fields are outside the guarantee. The XML exporter separately checks its record schemas and any supplied sidecar.

## Reproduce

```sh
python3 -I harness/build.py --lint
python3 -I harness/property_edit_check.py build/exsanguinate --ghidra
python3 -I harness/import_xml_check.py build/exsanguinate
python3 -I harness/export_xml_check.py build/exsanguinate
```

Omit `--ghidra` for the native fixture alone. With it, the harness uses the Ghidra slot queue and temporary projects under `build/`. The Java script seeds a synthetic 64-byte file, exports PROGRAM XML and checks the original and edited files in separate fresh headless imports. The harness compares the entire edited JSON project with an independent expected value and repeats the native XML import. Java checks typed values, a second same-name address, an untouched void flag, double, bookmark and all 64 bytes.

On 2026-12-27 the isolated release build on base `0003f5e` with Blood source `2be9cb62` passed lint, both XML suites, the competing writers check, 30 rejected transactions and 19 malformed or ambiguous projects. Ghidra 12.0.3 verified eight changes among 18 properties, including the signed integer endpoints, a nested option and multiline UTF-8 text. The repeatable control uses `x86:LE:32:default`. With the 64-bit language, Ghidra's own empty FUNCTIONS section triggers an unrelated FunctionPurgeAnalysisCmd error on the untouched control import. Its applyTo method rejects address spaces wider than 32 bits.

## Source and scope

The native rules adapt [PropertiesXmlMgr.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/Base/src/main/java/ghidra/app/util/xml/PropertiesXmlMgr.java), especially processPropertyMapEntry, processPropertyListEntry and writePropertyLists. The numeric and boolean spellings follow [XmlUtilities.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Framework/Generic/src/main/java/ghidra/util/xml/XmlUtilities.java) and [XmlAttributes.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Framework/Generic/src/main/java/ghidra/util/xml/XmlAttributes.java). These Ghidra 12.0.3 sources use the [Apache License 2.0](../../LICENSE-GHIDRA.txt). The Blood implementation applies a narrower signed range and edits saved JSON tokens. Ghidra decides how registered defaults, aliases and pre-existing options behave on import. The headless check covers the synthetic options described above.
