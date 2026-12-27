# Local batch projects

Use a different, new output directory for each run. Its parent must already exist and be trusted.

```sh
G=/Applications/ghidra_12.0.3/Ghidra
build/exsanguinate batch import build/first "$G/Processors" build/sample-a build/sample-b
build/exsanguinate batch process build/reopened build/first/1.json build/first/2.json
```

- `import` loads each explicitly named local program through the native snapshot builder and renders the workbench. The installed processor catalog is a trusted input. The same AArch64 and x86-64 selection, 2 MiB input bound and 8,192 instruction-attempt limit apply as in `snapshot`.
- `process` reads existing workbench projects up to 16 MiB each. It validates them through the workbench renderer and preserves their original JSON bytes, including whitespace and edits. It needs no processor catalog. Neither mode executes a sample or starts another program.
- Only explicit regular files are accepted. The final input path component cannot be a symbolic link. Parent directories are resolved normally. Every argument is checked before creating the output directory, so a missing input cannot be satisfied by an earlier output.

## Run a saved edit on several programs

Save this example as `rename.json`. It checks the entry name before renaming it. Use the address and name from the projects you want to edit.

```json
{"version":1,"operations":[
  {"op":"assert_function","address":"0x1000","name":"decode"},
  {"op":"rename_function","address":"0x1000","from":"decode","name":"decode_sample"}
]}
```

```sh
build/exsanguinate batch script build/reviewed rename.json one.json two.json
```

The [project script](script-project.md) is read once. Each input gets its own transaction. A failed assertion or invalid operation leaves no snapshot or workbench for that input. Other programs still run. Check `index.json` for individual errors and open `index.html` to review the successful programs. A script with `project_sha256` can only apply to byte-identical copies of that revision. The original files stay untouched.

## Offline project manager

When one or more inputs succeed, open `index.html` in the output directory.
It lists all inputs in order, including failures. Filter by file name, path,
processor, language ID, format, status or error. Sort by file name, function count or total
comments and bookmarks. Each successful item opens its own workbench or
downloads its saved JSON. Keep the directory together when moving it.

The page uses the manifest captured when the batch finished. It shows 100
entries at a time and loads no scripts or data from a server. Processing
the edited snapshots into a new directory refreshes the counts. If every
item fails, only the JSON report is produced.

## Output and failure handling

The command creates the directory with mode 0700 on POSIX and uses exclusive file creation. It refuses to reuse a directory, file or symlink. Inputs are numbered from 1 in argument order, including failures and repeats. Successful input 3 produces `3.json` and `3.html` even if input 2 failed. On a page write failure, the command removes the just-created snapshot and reports any cleanup failure.

The last file is `index.json`. Standard output carries the same JSON bytes. The index contains `exsanguinate_batch` version 1, `mode`, `items`, `total`, `succeeded` and `failed`. Each item contains its numeric `id`, exact `input` argument, boolean `ok`, relative `snapshot` and `workbench` filenames and an `error`. Successful rows include the format, processor, language ID, function count, comment count and bookmark count. Absent or overlong format, processor and language strings (over 256 bytes) are shown as empty. Success has a null error. Failure has null filenames and a message identifying the failed step. The index includes supplied paths, and project files may contain program bytes, strings and annotations.

Exit 0 means every item succeeded. Exit 1 means one or more failed and the rest were attempted. Exit 2 indicates invalid usage, directory creation failure, index save failure or a stdout error. The last diagnostic distinguishes a saved index from a failed save. An interrupted run can leave individual files. Check for a complete, parseable index before consuming the directory.

## Reference check

The command split and per-program loop follow Ghidra 12.0.3's `AnalyzeHeadless.java` and `HeadlessAnalyzer.java` in `Ghidra/Features/Base/src/main/java/ghidra/app/util/headless/`. The output format is local to Exsanguinate.

From the repository root with the batch command registered, run

```sh
python3 -I harness/build.py --compiler blood-dev-head
python3 -B harness/batch_check.py build/exsanguinate --headless
```

Omit `--headless` to run just the native checks. The harness creates two tiny ELF64 programs that return seven, inserts an invalid file between them and uses a disposable folder under `build/`. It queues Ghidra through `harness/slot.py`, runs `-import` with analysis, then reopens the same project with `-process -readOnly -noanalysis`. A post-script reads the saved language, instruction addresses and lengths, and function entry addresses. The temporary project is removed on exit.

In the staged release build, import matched all three outcomes. Both tools kept the first and third programs and rejected the middle file. Ghidra exited 0 for that mixed import and logged the failure. Exsanguinate returned 1 with the failed row in the index. Reopening matched both saved programs. At each pass, 2/2 language IDs, 2/2 function starts and 4/4 instruction address/length pairs agreed, with zero missing or extra records.

| Program | Language | Function start | Instruction address and byte length |
| --- | --- | --- | --- |
| alpha | `x86:LE:64:default` | `0x401000` | `0x401000` (5), `0x401005` (1) |
| beta | `AARCH64:LE:64:v8A` | `0x401000` | `0x401000` (4), `0x401004` (4) |

Each successful import matched standalone `snapshot`, `open` and `workbench` byte for byte. Processing preserved each JSON and reproduced its HTML. The harness also passed reversed import order, repeated inputs, identical basenames, quoted and multiline names, invalid projects, missing files and catalog, directories, FIFO, symlinks, size bounds, existing destinations, and forced short writes of the page and index. The existing `open_check.py` passed on both programs. Blood lint reported zero findings for `batch.blood`.

One macOS arm64 run with `/usr/bin/time -l` gave the following startup-inclusive observations. Exsanguinate writes JSON and HTML. Ghidra starts Java, runs its project services and a post-script, and uses its own database. Only the records above were compared. These measurements do not establish a throughput or full-analysis speed ratio.

| Invocation | Wall seconds | Peak RSS in bytes |
| --- | ---: | ---: |
| Exsanguinate import | 0.05 | 31,064,064 |
| Ghidra import | 4.59 | 627,523,584 |
| Exsanguinate process | 0.00 (below displayed precision) | 3,260,416 |
| Ghidra process | 3.28 | 364,314,624 |

Remaining gaps include native Ghidra project storage, recursive folder selection and per-program timeouts. Import currently reloads the installed language catalog per program as the single-file path does.
