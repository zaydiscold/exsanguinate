# Bloodwork (`bw`)

Bloodwork is a headless reverse-engineering tool written in Blood. It reimplements useful parts of Ghidra and measures where it wins and loses against independent tools.

The current loader milestone supports ELF64, thin/fat Mach-O 64, and PE headers. `info` lists entry points and sections. `symbols` lists ELF symbols, undefined symbols as imports, ELF relocations, Mach-O dyld export names and linked libraries, and PE imports and named exports. Prefix a command with `--json` for a valid JSON envelope containing the same report text.

```sh
blood-dev build apps/bw -o /tmp/bw
/tmp/bw info /path/to/executable
/tmp/bw symbols /path/to/executable
/tmp/bw --json symbols /path/to/executable
```

PE export rows include ordinal, target RVA, and forwarder where present. Mach-O export names do not include resolved addresses yet. The JSON schema currently wraps the text report rather than exposing typed per-format fields. Arm64e chained-fixup decoding remains to be built.
