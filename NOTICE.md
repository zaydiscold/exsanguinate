# Notices

Exsanguinate is licensed under the [Apache License, Version 2.0](LICENSE).

## Blood source attribution

`source/pkg/binfmt` is adapted from `pkg/binfmt` in [Blood](https://github.com/anomalyco/blood), Copyright (c) 2026 Anomaly, licensed under the [MIT License](LICENSE-BLOOD.txt). The [clone diagnostic patch](docs/blood-split/fix.patch) and [wildcard catch patch](docs/blood-regressions/fix.patch) include source from Blood and use the same license.

# Ghidra source attribution

Portions of Exsanguinate are adapted from [Ghidra 12.0.3](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.0.3_build), licensed under the [Apache License, Version 2.0](LICENSE-GHIDRA.txt).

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

## Additional Exsanguinate ports

- The type archive reader and browser use Ghidra's CategoryPath, CategoryDBAdapterV0, DataTypeManagerDB, ComponentDBAdapterV0, PointerDBAdapterV2 and ArrayDBAdapterV1 for record layouts, path rules and type keys.
- The program archive reader adapts ProgramDB, AddressMapDB and VarKeyRecordNode to a read-only, flat RAM model. The workbench retains address keys when editing imported comments.
- The XML import and export paths use the PROGRAM format and the Java services for memory maps, symbols, functions, defined data, comments, references and bookmarks. Only explicitly supplied sidecars are opened.
- The function recognizer implements a subset of FunctionStartAnalyzer and the x86-64gcc and AARCH64_LE pattern files, with additional return, stack and overlap checks.
- Native C rendering uses formatting behavior from printlanguage.cc and printc.cc. Version comparison uses the one-to-one evidence rules of SymbolNameProgramCorrelator and ExactMatchBytesProgramCorrelatorFactory with local JSON records.
- The native SSA rule pool adapts Ghidra's `action.cc` opcode dispatch and `coreaction.cc` action order to a descendant worklist.
- `source/apps/bw/rules_*.blood` translates integer transformations from `ruleaction.cc` and the rule interface in `ruleaction.hh` to indexed IL operands.
- `heritage_masks.blood` adapts nonzero-mask propagation from `funcdata_varnode.cc` and local transfers from `op.cc`.
- `heritage_schedule.blood` and `rules_pool.blood` adapt operation insertion and replacement from `funcdata_op.cc` and `funcdata_varnode.cc` using a value arena and forwarding edges.
- `source/apps/bw/heritage_frontier.blood` and `ssa.blood` adapt MULTIEQUAL placement and renaming from `heritage.cc` to normalized register and stack slots.
- `source/apps/bw/rules_pieces.blood` adapts split comparisons, shifts, arithmetic and logical forms from `double.cc` and piece rules from `ruleaction.cc`.
- `source/apps/sang/dtprint_div_graph.blood` specializes `ruleaction.cc` RulePtrArith to constant offsets from declared scalar pointer arguments.
- `rules_subflow.blood` adapts `subflow.cc` SubvariableFlow tracing and `transform.cc` deferred replacement to independent SSA slices.
- `heritage_branch.blood` adapts edge removal, phi input repair and unreachable block removal from `funcdata_block.cc`.
- `rules_constseq.blood` adapts interference checks, base recovery, byte assembly and literal copies from `constseq.cc`.
- `ssa.blood` adapts the stack spacebase input lookup from `funcdata.cc` to interned register slots.
- `rules_range.blood` adapts unit-stride range combination and translation from `rangeutil.cc` and RuleRangeMeld in `ruleaction.cc`.
- `dtprint_div_flow.blood` adapts resolution of intra-instruction branches from `flow.cc`.
- `heritage_pcode.blood` and `dtprint_div_pcode.blood` adapt read/write range normalization from `heritage.cc` and scalar operation semantics from `opcodes.hh` and `opbehavior.cc`.

## Project and data interchange in Ghidra 12.0.3

The following files use Ghidra's Apache-2.0 sources as references or adapt their behavior.

- `archive*.blood` uses ArchiveTask, RestoreTask, JarWriter, IndexedLocalFileSystem, IndexedV1LocalFileSystem, LocalFileSystem, IndexedPropertyFile, ItemPropertyFile, PropertyFile, LocalFolderItem, Database and MetadataManager for project indexes and archive contents.
- `batch.blood` follows local import and processing in AnalyzeHeadless and HeadlessAnalyzer, writing an Exsanguinate JSON index and offline workbenches. The project list in `batch_home.blood` uses that index.
- `cheader*.blood` adapts composite C declarations and field ordering from SoftwareModeling's DataTypeWriter.
- `desk*.blood` follows the navigation behavior of Base's NavigationHistoryPlugin.
- `transfer.blood` uses VersionTracking's FunctionNameMarkupType and CommentMarkupType for function annotations.
- `symmap.blood` adapts ImportSymbolsScript.py from Jython and LinuxSystemMapImportScript.java from Base.
- `hexfile.blood` adapts IntelHexLoader, IntelHexRecordReader, IntelHexRecord, IntelHexMemImage and MotorolaHexLoader from Base.
- `gzf*.blood` and `import_gzf.blood` use BookmarkTypeDBAdapter, BookmarkDBAdapterV3, NamespaceManager, AddressRangeMapDB, FromAdapter, ToAdapter, RefListV0, RefListFlagsV0, BigRefListV0, RefType, SourceType, SymbolDatabaseAdapter, SymbolDatabaseAdapterV4 and MetadataManager.
- `import_xml*.blood` and `export_xml*.blood` adapt the PROGRAM DTD, ProgramXmlMgr, PropertiesXmlMgr, DataTypesXmlMgr, DefinedDataXmlMgr, DisplaySettingsHandler, FunctionsXmlMgr, MarkupXmlMgr, BookmarksXmlMgr, CommentsXmlMgr, MemoryMapXmlMgr, EquatesXmlMgr, ProgramTreeXmlMgr, RegisterValuesXmlMgr, CodeXmlMgr, RelocationTableXmlMgr and ExternalLibXmlMgr.
- The GZF reader also uses SymbolTableXmlMgr, SymbolType, MemorySymbol, ExternalLocationDB and MarkupXmlMgr for scoped symbols and external links.
- The offline project tree follows the behavior of ProgramNode and CategoryNode.
- `sourcemap.blood` uses source map filtering and address correlation from Base's DWARFImporter.
- `cparse*.blood` adapts composite and enum specifiers, declarators, packing directives, typedefs and parameter lists from Base's CParser, and function type records from DataTypesXmlMgr.
- `graphio*.blood` follows AttributedGraph, AttributedVertex, AttributedEdge, AbstractAttributedGraphExporter, GraphMlGraphExporter and DotGraphExporter for graph interchange.
- `gzf_write.blood` and `gzf_write_leaf.blood` follow CommentsDBAdapterV1, BookmarkDBAdapterV3 and VarRecNode for resizing inline annotations in existing database pages and ItemSerializer for repacking.
- `property_edit.blood` uses PropertiesXmlMgr, XmlUtilities and XmlAttributes for the interpretation of typed XML properties.
- `markup_table*.blood` follows the behavior of BookmarkTableModel and CommentTableModel.
- `hex_export.blood` uses IntelHexExporter, IntelHexRecordWriter, IntelHexRecord and MotorolaHexLoader for record and address conventions.
- `type_diff*.blood` follows Ghidra's datatype database adapters and BitFieldDBDataType for named references and bitfield identities.
- The local history commands follow the check-in and copy-out workflows of CheckInTask, VersionHistoryPanel, VersionHistoryTableModel and DomainFile. Exsanguinate uses its own snapshot format.
- `dtprint_div_convert.blood` adapts single-edge constant lookup and rendering from `ifacedecomp.cc`, `dynamic.cc`, `crc32.hh` and `printc.cc`.
- `program_diff*.blood` follows ProgramDiff and ProgramMemoryComparator for address sets and comparison categories.
- The project script operations follow selected GhidraScript, FlatProgramAPI and Function behaviors. The JSON script language is specific to Exsanguinate.
- The local timeline follows DebuggerTimeProvider, DebuggerSnapshotTablePanel and DebuggerThreadsPanel for snapshot and thread selection. It uses its own event schema.

## Additional Ghidra source references

The following Blood implementations use Ghidra 12.0.3 under the license above, with the additional [Ghidra 12.2](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.2_build) symbol reader noted below.

- The packed symbol reader adapts SymbolDatabaseAdapterV4 and 12.2's SymbolDatabaseAdapterV5. The comment writer follows the Comments table, leaf and overflow buffer formats in Framework/DB.
- PROGRAM XML stack storage follows FunctionsXmlMgr. The type editor follows StructureDataType, CreateDataBackgroundCmd, DataTypesXmlMgr and DefinedDataXmlMgr.
- Bitfield layout uses CParser.StructDeclarator, CompositeHandler, BitFieldDataType and AlignedComponentPacker as references. Clang supplies the target C layout for the x86 profiles.
- The C++ name reader adapts GnuDemangler and GnuDemanglerParser. The JVM reader follows the Java class format model in Processors/JVM.
- The review merger uses the association and markup model of Version Tracking. The typed difference sets use ProgramDiff and ProgramMemoryComparator.
- Structured loops, conditions and switches adapt GuardRecord, JumpBasic, BlockBasic, BlockWhileDo and PrintC in jumptable.cc, block.cc and printc.cc. Composite and union rendering uses type.cc, unionresolve.cc, printc.cc, RulePieceStructure in ruleaction.cc and RuleSplitStore in subflow.cc. Enum and floating-point formatting use the C printer and typed expression rules.
- Split-code handling and direct inlining use the flow and target checks in Ghidra’s flow.cc, including FlowInfo::newAddress, target, inlineClone, inlineEZClone, inlineSubFunction and testHardInlineRestrictions.
- Constant string copies use ArraySequence::formByteArray and selectStringCopyFunction from constseq.cc.
- The trace reader follows DBTraceSnapshot, DBTraceThreadManager, DBTraceObjectManager, DBTraceObjectValueData, SuccessorsRelativeVisitor and XmlSchemaContext in Framework-TraceModeling. The data type archive writer follows the composite and component database adapters in SoftwareModeling.
- Relative pointers and member selection adapt IfcPointerSetting in ifacedecomp.cc, TypePointerRel::evaluateThruParent in type.cc and PrintC::opPtrsub in printc.cc.
- Switch arm merging uses Merge::mergeOp and Merge::mergeTestRequired in merge.cc and RulePiece2Sext, RuleSubCommute and RulePropagateCopy in ruleaction.cc.
- The language catalog follows SleighLanguageProvider and the language description records in Framework/SoftwareModeling.
- The Windows object reader follows CoffFileHeader, CoffSectionHeader, CoffSymbol and CoffRelocation in Features/Base. The library reader uses CoffArchiveFileSystem and CoffArchiveHeader in Features/FileFormats as references. The PDB reader follows the MSF 7 stream readers, Pdb700, NameTable and PdbNewDebugInfo in Features/PDB.
