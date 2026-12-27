# Saved project symbol maps

Run from the repository root with the symmap command registered.

```sh
build/exsanguinate symmap import project.json ld64 sample.map > linked.json
build/exsanguinate symmap import linked.json system System.map > named.json
build/exsanguinate symmap export named.json > symbols.txt
build/exsanguinate symmap import named.json ascii symbols.txt > replay.json
python3 -B harness/symmap_check.py build/exsanguinate --ghidra
```

Use a different output path from either input. Shell redirection truncates files before the program starts. Exsanguinate v1 projects use the `bloodwork_project` version field and can be up to 64 MiB. Maps can be up to 16 MiB. Addresses are absolute hexadecimal with optional 0x or ram: prefix. Match the image base yourself. The importer does no rebasing or region validation.

* ASCII follows Ghidra 12.0.3 Jython/ghidra_scripts/ImportSymbolsScript.py with name, address and optional f or l. Export emits functions first, then labels. Identical address/name pairs collapse. Only existing function records produce f.
* System follows Base/ghidra_scripts/LinuxSystemMapImportScript.java with address, optional single-letter type and name. A trailing bracketed module becomes name__[module].
* Apple ld64 reads the live Symbols section, ignores file index zero linker entries and stops before dead-stripped symbols. It retains leading underscores.

Imports append non-primary IMPORTED global labels. Even f and T hints cannot create functions or replace existing names. Unknown project fields survive. Exact replay with no additions returns the original bytes. Scoped names and names outside printable single-token ASCII or starting with # are skipped with a count. Whitespace within an ASCII input name is unsupported. Malformed records abort before output. Export is a flat interchange format and cannot restore scope, primary status, provenance or function bodies.

## Checks

The harness builds a local clang Mach-O and tests a real analyzed project. Apple map output matched nm on 3/3 address/name pairs with zero extras. ASCII replay preserved the JSON bytes. Aliases, a missing function hint, invalid addresses, bad linker size and nested metadata passed. The queued headless Ghidra 12.0.3 Linux script and native importer agreed on 3/3 pairs with zero extras, including module spelling. The dump script reads the resulting symbol table.

A separate three-row comparison used the same compiled sample and map, with a minimal v1 project for native import. Darwin /usr/bin/time -l reported 0.00 s (below timer resolution), 2,621,440 bytes peak RSS for native import and 4.93 s, 559,185,920 bytes for analyzeHeadless including Mach-O loading, -noanalysis, both scripts and -deleteProject. These are startup-inclusive observations with different setup costs. No throughput claim. Ghidra ASCII behavior was checked from source only.

Remaining gaps include GNU and MSVC linker formats, non-default address spaces and scoped or multiword symbol interchange.
