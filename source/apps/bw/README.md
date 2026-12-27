# Exsanguinate analysis library

This namespace contains the executable loaders, native analysis passes and C renderer used by the [Exsanguinate command](../../../README.md). The directory name and the v1 project key `bloodwork_project` remain stable for existing callers.

From the repository root, [build Exsanguinate](../../../README.md#build) and try a local program.

```sh
clang -O2 -fno-inline harness/samples/demo.c -o build/sample
build/exsanguinate info build/sample
build/exsanguinate symbols build/sample
build/exsanguinate functions build/sample
```

See the [measurement guide](../../../docs/compatibility.md) for the current test scope and the [archived prototype report](../../../STATUS.md) for the original loader work.
