# Query project records

```sh
exsanguinate report PROJECT.json TABLE [--range START END] [--fields FIELD,...] [--format json|csv|html]
```

| Table | Records |
| --- | --- |
| `functions` | Function entries, signatures and available analysis metadata |
| `defined-data` | Datatypes, values, and child records such as display settings |
| `references` | Project references, or function references when the project-wide list is absent |
| `symbols` | Project symbols, or labels when the symbol list is absent |
| `labels` | Named labels |
| `bookmarks` | Bookmark types, categories and descriptions |
| `comments` | Addressed comments and their types |
| `memory` | Memory regions, permissions and available backing-file metadata |
| `strings` | Text, encoding flags and available addresses and file offsets |
| `source` | One row of project metadata |

```sh
exsanguinate report project.json functions --range 0x1000 0x10ff --fields address,name
exsanguinate report project.json references --fields at,to,kind --format csv
exsanguinate report project.json defined-data --fields address,datatype,datatype_namespace,children
```

- Range endpoints are inclusive, unsigned 64-bit hexadecimal addresses. Bare hex, `0x`, `0X` and `ram:` spellings are accepted. A range tests the row's start address, or `at` for a reference. Strings with only a file offset appear in unfiltered reports. The `source` table has no address filter.
- Imported PROGRAM XML memory references expose `operand_index`, `user_defined` and `base_address` through `--fields`. These retain the imported string values. Native references keep their `operand` column, and default report columns stay unchanged.
- Rows follow the order in the project. When flattening function references, both function order and reference order within each function are preserved.
- `--fields` selects exact field names in output order. Omitting it selects that table's default columns, which appear in the CSV and HTML headers even when no records match. Absent values are JSON `null`, empty CSV cells, or italic `null` in HTML.
- JSON is the default and emits an array of objects with the original JSON value types. CSV uses a header, CRLF record separators, and double-quoted cells. String cells contain decoded text, and structured cells contain JSON.
- HTML includes the table title, the project name when present, and the inclusive address range when supplied. It shows decoded text, JSON for structured values, and a message when no records match.
- The command reads a version 1 project snapshot, up to 16 MiB, through a regular file and emits up to 64 MiB to standard output. It uses the snapshot alone, including when the source executable or a sidecar is unavailable. Diagnostics go to standard error.

## Save or share an HTML report

Save the output as a single HTML file. The document includes its own styles and opens locally without a server or network connection. Use the browser’s Print command to print or save a landscape PDF with repeated column headers. For a wide table, select the fields readers need on paper.

```sh
exsanguinate report project.json functions --format html \
  --range 0x1000 0x10ff --fields name,address,prototype > functions.html
exsanguinate report project.json source --format html \
  --fields name,format,language,image_base,entry > project-summary.html
```

Run the synthetic command-line checks against a local build.

```sh
python3 -I harness/build.py --lint
python3 -I harness/report_check.py build/exsanguinate
```

Pass a pre-change executable as the second argument to compare exercised JSON and CSV output byte for byte.
