# Exsanguinate PROGRAM XML interchange

## Reproduce

Use the same sidecar for both commands. Keep it next to the output XML for Ghidra.

```sh
python3 -I harness/build.py --lint
build/exsanguinate import-xml source.xml source.bytes > project.json
build/exsanguinate export-xml project.json source.bytes > returned.xml
python3 -B harness/import_xml_check.py build/exsanguinate
python3 -B harness/export_xml_check.py build/exsanguinate
python3 -B harness/export_xml_ghidra.py build/exsanguinate
```

The last check needs Ghidra 12.0.3 and `analyzeHeadless` on PATH. It takes a Ghidra slot for each invocation, writes its temporary files under `build/` and deletes its projects. No existing program or project is required.

## Project records

The Blood reader and writer use the existing v1 project. New fields are optional. The exporter uses the structured fields after edits. It never appends an opaque copy of the original XML.

- `defined_data` keeps the declared address, datatype, namespace, optional size and value, display settings and type comments, even without bytes. `strings` is a separate decoded view. An explicit per-item endian setting overrides the processor setting. Unknown bytes stay unresolved. A scan result alone creates no data declaration.
- `data_types` records structures, unions, enums, typedefs and function definitions. Ordered `children` retain members, enum entries, parameter ordinals, return types, comments and display settings. Named types remain references, including self-references. The reader does not compute an ABI layout.
- `properties` preserves address maps and program options. Missing values and empty strings are distinct. Values stay strings, including signed hexadecimal integers, large numbers and encoded options. The reader never opens paths or instantiates option objects. Legacy address properties of type `bookmarks` become editable Note bookmarks and export once in the current format.
- Listing comments keep end-of-line, pre, post, plate and repeatable entries separate at the same address. Function comments stay attached to their function. A missing bookmark type defaults to Note. An absent symbol primary flag stays absent.
- Functions keep `library_function`, `return_type`, `stack_frame`, `register_vars`, explicit ranges and supplied prototype text. A library bookmark alone does not establish an import. Function ranges have exclusive ends in JSON. Code blocks and program-tree ranges preserve Ghidra's inclusive ends.
- Memory references retain operand, primary, user-defined and base-address attributes. Two operands can share the same endpoints. `markup` holds stack, external-library and equate references and manual text separately. Packed-program operand, source, primary and offset fields are translated where PROGRAM XML supports them.
- Additional records cover program provenance, compiler metadata, memory block comments, flags and bit/byte mappings, register values, code ranges, equate groups, program trees, relocations and external libraries. These declarations supply metadata only. They do not trigger analysis or fetch external libraries.

Structured records use lowercase XML attribute names with underscores. Polymorphic and child records add `kind`. Addresses are hexadecimal strings. Other attributes preserve the supplied spelling, including zero, empty values and signed offsets. Export checks the permitted tags, nesting and required fields for these records.

Only an explicit sidecar supplies initialized bytes. The reader checks the basename and bounds and records the sidecar digest. A mismatched sidecar fails export. Without a sidecar, export leaves out `MEMORY_CONTENTS`. Check project provenance, option values and external paths for private information before sharing.

## Ghidra comparison

On 2026-12-27 the judge created a local 128-byte file with a short string and zero padding. A headless script added declarations and annotations, verified them in memory and exported real PROGRAM XML. Independent fresh projects loaded the original and the native round trip with automatic analysis disabled. Both passed the Java assertions, including all 128 bytes. The second native import matched the first JSON project.

All 12 populated record groups matched the source, with no missing or changed records after normalizing hexadecimal address spelling, empty symbol namespaces, default content spans and empty container sections.

| Group | Matched / original |
| --- | ---: |
| Data types | 5 / 5 |
| Memory sections | 1 / 1 |
| Defined data | 5 / 5 |
| Equate groups | 1 / 1 |
| Listing comments | 7 / 7 |
| Properties | 14 / 14 |
| Bookmarks | 3 / 3 |
| Program trees | 1 / 1 |
| Entry points | 1 / 1 |
| Symbols | 2 / 2 |
| Functions | 1 / 1 |
| Markup records | 2 / 2 |

The seven listing comments include five kinds at one address plus plate and repeatable text at the function. The two nested function comments were checked separately. Java inspected the four seeded property maps and three custom program options directly. The XML comparison covered the remaining Ghidra-generated properties. Ghidra logged `Unsupported operation for language x86:LE:64:default (FunctionPurgeAnalysisCmd)` on both control and returned imports. Both scripts reached `XML_VERIFIED`.

One local run recorded wall time around each command and macOS maximum resident set size with `/usr/bin/time -l`. Queue waits were outside measurement. Ghidra includes JVM startup, temporary project creation and script checks. The native commands serialize records. These workloads differ and support no speedup claim.

| Operation | Seconds | Peak RSS in bytes |
| --- | ---: | ---: |
| Native import | 0.0069 | 3,276,800 |
| Native export | 0.0054 | 3,080,192 |
| Native reimport | 0.0058 | 3,244,032 |
| Ghidra control import and verification | 3.0702 | 381,337,600 |
| Ghidra returned import and verification | 3.0191 | 406,142,976 |

## Limits and remaining checks

1. The workbench address model accepts flat RAM. Segments, overlays and other spaces cannot be merged safely. XML input and the imported project are capped at 16 MiB, the explicit sidecar at 64 MiB and nested record depth at 32.
2. Synthetic CLI checks cover mapped blocks, register values, relocations, external libraries, stack/register variables, manual markup, legacy bookmarks, edits and malformed records. The live Ghidra fixture covers the populated groups above. A declaration can survive XML even when Ghidra ignores an option, type comment or unsupported display setting.
3. PROGRAM XML omits some packed-program facts, including exact memory reference kind, shift and symbol ID. Arbitrary vendor extensions, XML formatting, empty section markers and original document declarations have no lossless guarantee. A future comparison should cover multiple real memory sections and larger type libraries.
