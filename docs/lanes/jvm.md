# JVM class file inspection

Run `exsanguinate jvm FILE.class` to print one JSON document. The command opens a regular file of up to 4 MiB and reads the class file directly in Blood. A malformed or unsupported input returns a diagnostic on stderr and emits no JSON.

The schema marker is `bloodwork_jvm_class: 1`. Class, superclass, and interface names use JVM internal spelling such as `demo/Example`. Fields and methods appear in file order with their raw descriptors and numeric access flags. A method's `code` is null for abstract and native methods. The Code record contains the following fields.

- `offset`, `end`, and `length` for the half-open bytecode range in the original file, starting at the first byte of `code[]`.
- `max_stack` and `max_locals` from the Code header.
- `lines` containing `{pc, line}` entries in table order. The `pc` is measured from the start of that method's bytecode. Multiple LineNumberTable attributes contribute their entries in file order.

`source_file` is null if the class has no SourceFile attribute. The bytecode range remains available when debug tables are absent.

The parser supports standard class files with major versions 45–67 and minor version 0, plus 45.1–45.3. It refuses preview versions, module descriptors, unknown constant-pool tags, and isolated UTF-16 surrogate units in exposed metadata. It understands the sizes of every constant-pool tag in those versions. It checks bounds, the types of constant-pool entries it follows, descriptor syntax, Code presence and range bounds, exception ranges, and line PC ranges. Other attributes are skipped by their declared lengths. This scope covers class structure and debug metadata. Bytecode verification, instruction decoding, bootstrap resolution, signatures, annotations, and JAR archive loading are outside the command's scope.

The reference is the installed Ghidra 12.0.3 `JVM-src.zip` under `Ghidra/Processors/JVM/lib/`. The corresponding sources under `ghidra/javaclass/format` are `ClassFileJava`, `FieldInfoJava`, `MethodInfoJava`, `constantpool/ConstantPoolFactory`, `attributes/CodeAttribute`, `attributes/LineNumberTableAttribute`, and `attributes/SourceFileAttribute`. In particular, Ghidra records its Code offset after the four-byte code length and before the first byte of the method body. This implementation follows that convention and decodes modified UTF-8 metadata into Unicode scalars for JSON.

Run the synthetic fixtures with a local JDK 17 or later.

```sh
python3 -I harness/jvm_check.py build/exsanguinate
```

The harness compares the native result with `javap -p -v`, then checks file offsets independently from raw Code headers. It covers classes and interfaces, overloaded methods and arrays, Unicode names, lambdas, abstract and native methods, exception handlers, two-slot constants, and builds with and without debug data. It also exercises the CLI's refusal behavior with mutated copies and a compiled module descriptor.
