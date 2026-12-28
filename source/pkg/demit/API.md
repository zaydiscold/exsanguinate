# C token and expression output

`demit` emits plain C text for a caller that already knows the names, types, and expression structure. Import it with `Dep { name: "demit", caps: [.Env, .Stdio] }`. The library calls below require no services. The package declares these capabilities for the differential judge entry point.

## Expressions

Build a `Vec<Expr>` in child-before-parent order. Node IDs are `u32` indices. Share nodes where appropriate. Each use of a shared node emits its expression independently.

| Node | Contents |
| --- | --- |
| `Expr.Atom` | One text token, for example an identifier or a formatted literal |
| `Expr.Blank` | An empty operand, for example the arguments in `f()` |
| `Expr.Unary` | A unary `COperator` and its child ID |
| `Expr.Binary` | A binary `COperator` and left and right child IDs |

`emit_expression(mut printer, nodes.view_of(), root)` emits the selected root into an existing `EmitPrettyPrint` and returns `Result<(), EmitError>`. A bad root, forward reference, or operator arity produces `InvalidExpression`. Clear the emitter before reusing it after an error.

The alternative streaming interface is `ExpressionStack.new()`, followed by `push_op(mut printer, operator)` and `push_atom(mut printer, text)`. Push operators before their operands and push operands left to right. Pass `.None` for a blank atom. The stack must be empty after the last operand. `COperator.token()` supplies the table entry, including stage count, precedence, associativity, spacing, and indentation bump. `COperator.negated()` returns the alternate comparison where one exists.

## Layout

Create an `EmitPrettyPrint` with a width of 20 through 10,000 bytes. Open a group for the document before emitting text. Use `open_group` and `close_group` for document, function, prototype, return type, declaration, and statement boundaries. `block_boundary` maps the ignored plain-text block tags.

| Method | Effect |
| --- | --- |
| `text` | Emits one indivisible, UTF-8 text token |
| `spaces(count, bump)` | Adds a place where the printer may break and indent |
| `line()` / `line_at(indent)` | Forces a break at the current group indent or an absolute column |
| `open_paren(text)` / `close_paren(text)` | Emits a bracket pair and groups its contents |
| `start_indent()` / `stop_indent()` | Pushes or pops the configured indent increment within a group |
| `start_comment()` / `stop_comment()` | Groups comment text and inserts `comment_fill` after breaks |
| `flush()` | Commits pending tokens and returns the plain text or an `EmitError` |

The default indentation increment is two. Widths are measured in UTF-8 bytes, as in Ghidra. Supply matching delimiters and call `flush` after closing the document group. `clear` resets the buffer and layout state. `set_max_line_size` validates the new width and clears the emitter.

`EmitNoMarkup` writes text, brackets, spaces, and explicit newlines immediately. Use `output()` to retrieve its text. Its indent controls only affect subsequent calls to `line()`.

## Literals

- `push_integer(value, size, signed, options)` returns the C spelling. Input size is in bytes. `IntegerFormat.new()` chooses a natural base and leaves suffixes empty. The caller can set `base` to `.Hex`, `.Decimal`, `.Octal`, `.Binary`, or `.Character` using symbol or type information. Symbol and equate lookup belongs to the caller.
- `push_float(bits, size, scientific)` returns the C spelling for binary32 or binary64 bits, including signed infinity and NaN. It follows PrintC's `FLOAT_UNKNOWN` fallback for other sizes.
- `character_literal(value, size, format)` returns a quoted character using the prefix and hex flags in `CharacterFormat`. `print_unicode` appends one codepoint with Ghidra's escape rules.
- `string_literal(bytes, format)` accepts UTF-8, UTF-16, or UTF-32 units of width 1, 2, or 4 as specified by `StringFormat`. Its result includes text and `.Terminated`, `.Exhausted`, or `.InvalidEncoding`. The caller supplies the already decoded target bytes and decides whether the wide prefix or truncated marker is appropriate. The parser checks bounds before reading a full unit or surrogate pair.

## Differential checks

Run `python3 -I harness/demit_check.py expr --count 100000`, repeat with `tokens`, and run `literal --count 100000` for the leaf formatters. The oracle uses the pinned repository Ghidra objects. Case IDs provide repeatable input seeds. `--first ID --count 1` reruns one case.
