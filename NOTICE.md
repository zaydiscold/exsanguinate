# Ghidra source attribution

Portions of Sanguinate are adapted from [Ghidra 12.0.3](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build), licensed under the [Apache License, Version 2.0](LICENSE-GHIDRA.txt).

- `source/pkg/sleigh` translates the C++ processor engine in `Ghidra/Features/Decompiler/src/decompile/cpp` to Blood. It uses indexed tables, checked reads, and a separate context map.
- `harness/build_judge.sh` builds a local comparison executable. The changes it applies to local copies of the C++ sources are in `harness/judge_patch.py`. The installed Ghidra distribution stays unchanged.

The processor specifications and Ghidra installation remain external inputs.
