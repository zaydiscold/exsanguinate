# C++ symbol demangling

Use `build/exsanguinate demangle SYMBOL [SYMBOL ...]` to print one result per
argument, in order. The command keeps duplicates and prints unknown symbols
unchanged. It never changes a project or starts an external demangler.

```sh
build/exsanguinate demangle _ZN7orchard5fruit4pickEi __ZN7orchard5fruit4pickEd plain
build/exsanguinate demangle --json _ZTV1A _Z1fi@V1
```

The first command prints

```text
orchard::fruit::pick(int)
orchard::fruit::pick(double)
plain
```

The second returns an ordered array. Each record retains the original symbol.

```json
[{"symbol":"_ZTV1A","text":"vtable for A","kind":"address-table"},{"symbol":"_Z1fi@V1","text":"_Z1fi@V1","kind":"unchanged"}]
```

Use `--file PATH` in place of the arguments for a regular UTF-8 file up to
2 MiB, one symbol per line. Put `--json` before `--file` to get records.
LF and CRLF work, as does a final line without a newline. An empty line
stands for an empty name. Use `--` before literal names such as `--file`.
A missing argument, unreadable file, invalid UTF-8 file, or ASCII control
character in a name returns 2. Input validation precedes output. A preserved
name is a successful result.

## Port boundary

[The command](../../source/apps/sang/demangle.blood) adapts the filtering
and wrapper handling of [GnuDemangler.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/GnuDemangler/src/main/java/ghidra/app/util/demangler/gnu/GnuDemangler.java)
and the descriptive prefix handlers of [GnuDemanglerParser.java](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/GnuDemangler/src/main/java/ghidra/app/util/demangler/gnu/GnuDemanglerParser.java)
from Ghidra 12.0.3, IP GHIDRA, [Apache-2.0](../../LICENSE-GHIDRA.txt).
The existing [Blood parser](../../source/apps/bw/demangle_cpp.blood) reads
the Itanium grammar and renders LLVM-style signatures. The command shares
that parser with function listings, project export and decompiler comments.
Those paths keep their existing behavior.

- `_Z` and the extra Mach-O underscore are accepted. Versioned symbols with
  `@`, triple-underscore names, non-C++ schemes, inputs over 4,096 bytes
  and failed parses return `unchanged`. The parser limits depth, work and
  rendered length. The command does not validate every C++ grammar rule.
- For `_GLOBAL_` wrappers, the original prefix precedes the complete readable
  payload. `DW.ref.` becomes `DWARF Debug ` ahead of the payload. JSON marks
  these as `global` or `dwarf-reference`. A failed payload preserves the
  entire input. This is a display convention for the command.
- The `address-table` group covers vtables, construction vtables, VTTs
  and typeinfo objects. Other special kinds are `typeinfo-name`, `thunk`,
  `tls-init`, `tls-wrapper` and `guard`. Remaining decoded names use
  `symbol`, which makes no function-versus-data claim.
- Ghidra's legacy GNU formats, user replacement files, typedef simplification,
  program database objects and signature application are outside this port.

## Reproduction

```sh
python3 -I harness/build.py --lint
python3 -I harness/demangle_check.py build/exsanguinate
```

[The check](../../harness/demangle_check.py) compiles its own C++17 source
twice with Clang. It reads defined Itanium names with `llvm-nm` and checks
both output modes against `llvm-cxxfilt -n` for ELF and `llvm-cxxfilt -_`
for Mach-O. It checks special kinds independently from ABI tags. The fixture
includes overloaded functions, repeated types, nested templates, packs,
constructors, destructors, operators, member pointers, ref qualifiers,
virtual inheritance, thread-local data and a guarded local static.

On 2026-12-27, a disposable build from `1ba4486` with this command wired into
the dispatcher passed lint with Blood 0.0.25. Apple Clang 21.0.0 compiled
both objects. LLVM 23.1.8 and Exsanguinate agreed on 64 decoded names in
x86-64 ELF and the same 64 with Mach-O decoration on arm64. Both kept
`__ZN7orchard5fruit7currentE$tlv$init` unchanged. These are two builds of
one fixture. The check also passed 26 unchanged inputs, six wrapper,
suffix and repeat cases, error handling, and 1,548 ordered file rows.
The wrapper text and classification checks exercise the conventions above.
No Ghidra runtime comparison was made.
