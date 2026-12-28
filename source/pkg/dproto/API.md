# Calling convention storage

The spec and storage interfaces are ports of Ghidra's `architecture.cc`, `fspec.cc` and `modelrules.cc`. Give `Architecture.read` a decoded `sleigh.Language` and the processor and compiler XML bytes. If a language selection has `truncate_space` entries in its language definition, pass them to `Architecture.read_with_truncations` in declaration order. `SpecError` carries a malformed XML offset or a named spec error.

## Address and model indices

- `StorageRange { space, offset, size }` uses the `sleigh.Language.spaces` indices and byte offsets. `Architecture` appends the official stack space and any additional spacebase spaces. Use `space_index` and `space_name` to map names.
- `NIL` means no space, resource entry or model. `JOIN_SPACE` identifies storage with physical pieces ordered most significant first. A single physical piece with a different logical size represents floating-point extension.
- `Architecture.assign_parameter_storage` interns joined results and returns their join-space offsets. `ProtoModel.assign_parameter_storage` works with a read-only assignment context and returns the physical pieces directly. Use those pieces and `join_delta` as the identity of a joined result from the read-only method.
- `model_index` supplies the index for a name. `default_model`, `eval_called_model`, and `eval_current_model` expose the selected defaults. `unknown_model` creates a model that uses the default convention. Resolve merged conventions with `ProtoModel.select_model` over active input ranges before assigning storage.

## Datatype seam

`Prototype` carries an output descriptor, formal input descriptors, and `first_vararg` (the zero-based index of the first variadic argument, or `-1`). Start with `TypeDescriptor.scalar(size, alignment, metatype)` for a primitive. Set `Metatype.Void` for a void result. Use `aligned_size` when the caller already knows the type factory’s padded byte count. Aggregate callers supply a flattened, offset-ordered list of `Primitive { offset, size, alignment, metatype, identity }` with offsets relative to the aggregate. The optional identity distinguishes different primitive types that share storage properties. Supply the common primitive refinement for unions. Mark `valid_primitives` false if the aggregate has no valid decomposition, and mark `contains_union` for decompositions involving a union.

The descriptor represents storage-relevant type data and can be constructed from a future type factory. Parsed data organization remains available as the `data_organization` node of `compiler_spec`. Its children and attributes retain the input values.

## Call and recovery

- Assignment returns output first, then the hidden return pointer when present, then the formal inputs. Each `ParameterStorage` holds its range, joined pieces where applicable, metatype, and the indirect, hidden-return, and this-pointer flags.
- `ProtoModel.has_effect` classifies a range as preserved, killed by the call, return address, or unknown. Effects, likely trash, internal storage, extrapop, and parameter and local scope ranges are available on each convention.
- Register each trial in a `ParamActive`, mark its observed state, then call `derive_input_map` or `derive_output_map`. Recovery can add unreferenced trials. Each trial retains its source slot and points at an entry of the resource list. A synthetic slot is `-1`. Keep the list alive while using the indices. If distinct entries share one resource group, Blood orders them by their declaration indices. Ghidra compares their allocated pointer addresses.
- `Architecture.tracked`, `register_data`, `memory_blocks`, and `global_ranges` expose the processor and compiler storage metadata. Use `tracked_at` to read the effective register set at a code address. Other processor metadata and p-code injection elements are available in the parsed XML for their respective consumers.
