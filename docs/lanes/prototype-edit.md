# Edit a function signature

`exsanguinate prototype apply` edits one local function in an Exsanguinate project imported from Ghidra PROGRAM XML. Select the function by its hexadecimal entry address. The inspection returns the selected function record and an `expect` token tied to that address and the exact project bytes.

```sh
B=build/exsanguinate
"$B" import-xml program.xml program.bytes > project.json
"$B" prototype inspect project.json 0x400000 > inspection.json
token=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["expect"])' < inspection.json)
"$B" prototype apply project.json 0x400000 --expect "$token" \
    --signature 'int inspect_me(int arg)' > edited.json
"$B" export-xml edited.json program.bytes > edited.xml
```

Supply the same memory sidecar when the original XML includes memory contents. For an XML file with no memory contents, omit the sidecar argument from import and export. Apply writes the revised project to stdout and leaves both input files intact. The output can be imported into a fresh Ghidra program using the exported XML and its sidecar.

A missing address reports `FunctionNotFound`, duplicate function addresses report `AmbiguousFunction`, and any change to the input bytes since inspection invalidates the token. To retry after a change, inspect the current project again. The declaration must use the function's current unqualified name. The project and exported XML retain the qualified name.

This command uses the existing C declaration parser and its System V ABI checks for the supported little-endian ILP32 and LP64 project formats. It accepts built-in scalar and pointer types, typed parameter lists, `(void)`, single-dimension array parameters that decay to pointers, and variadic declarations. The editor rejects project-defined type references, builtin type collisions, function pointer declarators, rename attempts and external functions. The editor returns `UnsupportedSignature` for `const` and `volatile` declarations because the storage types used to reconstruct signatures omit these qualifiers. A nonempty stack frame requires a valid parameter offset to distinguish old stack parameters from locals on the supported downward-growing stacks.

The edit updates the selected function's C prototype and XML return type. It removes the previous signature's register and stack parameter storage and saved purge size so Ghidra can assign storage for the new signature. Stack locals, function ranges, comments, datatypes, labels, bookmarks, references, other function records and sidecar bytes are retained. The scope is the PROGRAM XML round trip.

```sh
python3 -I harness/prototype_edit_check.py build/exsanguinate
PATH=/Applications/ghidra_12.0.3/support:$PATH \
    python3 -I harness/prototype_edit_check.py build/exsanguinate --ghidra
```

The synthetic fixture contains two functions with the same leaf name, a disjoint function body, a stack local, old parameter storage and initialized data. The native check compares the whole round-tripped project, including the neighboring function and data records. It exercises rejection paths and checks four- and eight-byte return pointer metadata. The optional Ghidra 12.0.3 check imports both XML files into fresh headless projects and checks the typed return and parameters, varargs, the neighbor's original signature, the retained stack local, function comments and the sidecar bytes at their mapped address.

Ghidra's `FunctionsXmlMgr` uses `TYPEINFO_CMT` for the C signature, `RETURN_TYPE` for the datatype record, and `STACK_VAR` and `REGISTER_VAR` for storage records. The headless check uses the installed 12.0.3 distribution and the repository's shared Ghidra slot queue.
