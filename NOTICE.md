# Ghidra source attribution

Portions of Sanguinate are adapted from [Ghidra 12.0.3](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build), licensed under the [Apache License, Version 2.0](LICENSE-GHIDRA.txt).

- `source/pkg/sleigh` translates the C++ processor engine in `Ghidra/Features/Decompiler/src/decompile/cpp` to Blood. It uses indexed tables, checked reads, and a separate context map.
- `harness/build_judge.sh` builds a local comparison executable. The changes it applies to local copies of the C++ sources are in `harness/judge_patch.py`. The installed Ghidra distribution stays unchanged.
- `source/apps/sang/annotations.blood` implements the annotation records from Ghidra's Java `CommentsXmlMgr`, `BookmarksXmlMgr` and `SymbolTableXmlMgr` as a Blood XML editor that leaves unrelated sections in place.
- `source/apps/sang/catalog.blood` adapts the language definitions and context settings from `SleighLanguageProvider.java` and `SleighLanguage.java`. This reader resolves files relative to each installed processor's languages folder.
- `source/pkg/sleigh/behavior.blood` ports scalar operations from Ghidra’s C++ `opbehavior.cc` using explicit integer sizes and unknown results.
- `source/apps/sang/decompiler_*.blood` adapts the C++ `loadimage_xml.cc` and `testfunction.cc` data readers and string checks. `harness/stock_datatests.py` adds output capture to a temporary copy of the test driver.
- `source/apps/bw/divopt.blood` adapts the unsigned reciprocal multiplication rule from Ghidra’s `ruleaction.cc` to Blood SSA expressions.

- `source/apps/sang/packed*.blood` implements Ghidra’s `ItemSerializer` and `ItemDeserializer` framing with Blood byte streams and raw DEFLATE.
- `source/apps/sang/db_*.blood` ports the read path for selected Ghidra DB structures from `LocalBufferFile`, `DBParms`, `MasterTable`, `TableRecord`, `LongKeyInteriorNode`, `VarRecNode`, `ChainedBuffer`, `CommentsDBAdapter` and `CompositeDBAdapter`. The Blood code uses a read-only byte slice and validates the page references it visits.

The processor specifications and Ghidra installation remain external inputs.
