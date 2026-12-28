# Ghidra processor languages

Use the installation's `Ghidra/Processors` directory. The first command keeps the existing tab-separated ID, status, SLA path and processor spec path for scripts. The next two produce detailed JSON.

```sh
P=/Applications/ghidra_12.0.3/Ghidra/Processors
build/exsanguinate languages "$P"
build/exsanguinate languages "$P" --json
build/exsanguinate languages "$P" --processor x86
```

The JSON object has `bloodwork_languages` set to 1 and a `languages` array sorted by ID. Filtering implies JSON and also accepts an explicit `--json` in either option order. A filter matches the entire XML processor name, ignoring ASCII case. The processor can differ from the ID prefix. Unknown processors and invalid arguments exit 2. A malformed catalog exits 1 and I/O failures exit 2. The command validates the whole catalog before filtering and emits no partial JSON.

The four-column output keeps hidden definitions and recognizes only the literal `deprecated="true"`. The detailed JSON filters out hidden entries and accepts XML boolean spellings such as `1`.

## Reading a row

- `id`, `processor`, `variant`, `version`, `description` and `deprecated` describe the language. Version text keeps leading zeroes, including `1.01`. Two IDs can share an SLA while selecting different processor specs.
- `bits` is the declared size. `instruction_endian` defaults to `endian` when absent. Each `truncate_space` entry preserves the space name and the size in bytes.
- `compilers` lists each compiler's ID, name and relative `.cspec` filename in declaration order. `default_compiler` is the first ID. For example, the 32-bit default x86 language selects `windows`.
- `aliases` contains all `external_name` pairs in declaration order. Keep the tool with its name. A single tool can have multiple names, and some tools identify mapping files.
- `sla` and `pspec` resolve against the processor module's `data/languages` directory, including for nested definitions such as deprecated RISC-V languages. Compiler filenames use that same base.

## Source and scope

Both installed releases include `Framework/SoftwareModeling/lib/SoftwareModeling-src.zip` under `Ghidra`. In `ghidra/app/plugin/processors/sleigh`, see `SleighLanguageProvider.read` at lines 209 and 175 and `SleighLanguage.getDefaultCompilerSpec` at lines 1171 and 1135 for 12.0.3 and 12.2 respectively. `ghidra/program/model/lang/BasicLanguageDescription.java` line 81 preserves compiler declaration order in both.

Detailed mode reads regular `.ldefs` files up to 4 MiB each and descends at most 32 levels below each languages directory. It rejects final-component file symlinks, duplicate language or compiler IDs, repeated truncations of one space, malformed required fields and unsupported child elements. It excludes hidden development entries and retains deprecated entries. It uses the shared XML scanner, description text reader, file name checks and catalog spec type. The original TSV command keeps its existing reader and validation behavior.

This is a metadata reader for the shipped processor tree. It does not load language engines, check the existence or case of referenced files, search extension directories, or perform full schema validation. The comparison below measures agreement with the XML on disk. It does not run Ghidra's Java provider.

## Reproduce

```sh
python3 -I harness/build.py --lint
python3 -I harness/languages_check.py build/exsanguinate \
  /Applications/ghidra_12.0.3/Ghidra/Processors \
  /opt/homebrew/opt/ghidra/libexec/Ghidra/Processors
```

The harness accepts one or more processor directories. Python ElementTree independently reads every definition. The checks compare the full JSON, each processor filter and the exact legacy TSV bytes. On 2026-12-27 the isolated native release build passed with zero lint findings.

| Installed release | IDs | Processor filters | Deprecated | Compiler selections | External names | Space truncations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 12.0.3 | 181 | 58 | 12 | 271 | 537 | 18 |
| 12.2 | 189 | 59 | 12 | 282 | 595 | 18 |

Synthetic fixtures cover XML entities, comments, CDATA, Unicode, hidden entries, a major-only version, repeated tool names, and a default compiler whose ID differs from `default`. All 47 invalid invocations and inputs produced the expected nonzero exit code, a diagnostic and empty stdout.
