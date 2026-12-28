# Open a saved program

`open` accepts a version 1 Exsanguinate snapshot, a packed Ghidra program or a PROGRAM XML export. It writes an offline workbench to standard output. File extensions are case insensitive. No processor directory is needed for these saved programs.

```sh
exsanguinate open snapshot.json > snapshot.html
exsanguinate open program.gzf > packed.html
exsanguinate open program.xml --bytes program.bytes > mapped.html
```

For XML, pass the matching byte file explicitly to include mapped bytes. Without it the reader only uses the XML. The reader never opens a filename found inside a document. The packed program limit is 128 MiB. XML, JSON and the resulting snapshot are each limited to 16 MiB. Use regular files. The saved page embeds program content and can contain filenames, strings and comments.

## Keep a collection

```sh
exsanguinate batch load collection snapshot.json program.gzf program.xml > load.json
exsanguinate bundle pack collection saved.bundle
exsanguinate bundle unpack saved.bundle restored
```

Choose fresh directories for both the collection and the restored copy. Open `collection/index.html` to browse the workbenches. Each successful item has a numbered JSON file and HTML page. The manifest preserves the input order and any item errors. A bad item sets the exit status to 1 while other items continue. The command returns 2 for usage or collection-level errors. Batch XML loads use the XML alone. To use mapped bytes in a collection, first run `exsanguinate import-xml program.xml program.bytes > mapped.json` and include that JSON in the batch.

## Check the result

```sh
python3 -B harness/load_projects_check.py build/exsanguinate program.gzf
```

The [check](../../harness/load_projects_check.py) compares each direct page byte for byte with the same program opened through a separate import and workbench command. It also checks sidecar selection, four independent bad inputs, manifest order and bundle restoration. See [the workbench](workbench.md), [batch commands](batch.md) and [portable bundles](project-bundle.md).
