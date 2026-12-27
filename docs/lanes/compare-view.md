# Compare two saved projects offline

Use a fresh filename for each output. Shell redirection would truncate an existing file before the command could read it.

```sh
build/exsanguinate compare BASE.json TARGET.json --html > review.html
build/exsanguinate compare BASE.json TARGET.json > comparison.json
```

Open the HTML file locally. The Blood command embeds the native comparison and the evidence needed for the page. The controls run in JavaScript without a server. **Save comparison JSON** downloads the same bytes as the second command, including rows hidden by filters. The report contains filenames, function names, recorded C, byte evidence, calls and associated annotations. Treat it as project data.

## Reviewing a change

1. Select **Changed** or **Annotation changes**. The base appears on the left and the target on the right. Narrow displays stack them. Choose **Body**, **Annotations** or **Calls** to inspect what determined the result.
2. Press **/** to search function names, entry addresses, annotation records and C text. A matching hexadecimal entry takes precedence over partial text matches. Search can open a later page containing a hit. Sort by either address or by function name. The name sort prefers the target name.
3. When both sides have evidence, use **Differences only** where available to hide identical rows. The body view can switch between bytes and C. It highlights literal differences in the displayed representation. For instance, a display name change can alter a declaration while normalized C remains unchanged.
4. Select a known destination under **Calls** to inspect that function. **Return to caller** restores the earlier query, order and evidence view. Unknown targets remain unresolved.
5. Use **J** and **K** for the next and previous results. **M** toggles **Mark reviewed**. Select **Unreviewed only** for a shorter queue. Review marks last until reload. To carry supported edits into another project, use the separate [transfer command](transfer.md).

## Reading the evidence

The native matcher supplies the pairs, basis, status and reasons. A unique symbol, exact bytes or normalized complete C can establish a pair. Renames and moves overlap the status filters. An unchanged body can still have changed calls or annotations. **Uncertain** covers inconclusive paired results and individual records with conflicting, non-unique or incompatible evidence. The latter stay separate. **Added** and **Deleted** mean target-only and base-only records without shared evidence. They do not establish that code was actually inserted or removed.

Annotations include per-function records and comments or bookmarks that the matcher assigns to one function range. **Compared fields** shows the canonical record with entry-relative offsets. The viewer aligns equal records first and then unique remaining positions of the same kind. Repeated records keep their multiplicity. Labels and unowned project notes fall outside this comparison. Empty evidence and unavailable evidence have different captions.

The native limit is 16 MiB per input. The browser pages through 60 results or 80 evidence rows at a time. Literal C alignment uses a line comparison table capped at 250,000 cells, then falls back to line numbers. C text over 65,536 UTF-16 units appears in separate blocks. These presentation limits leave the native classification and exported JSON intact.

## Verification

Use the same Node, Playwright and offline Chromium setup as the [workbench checks](workbench.md). The analyzed sample is optional.

```sh
python3 -B harness/version_check.py build/exsanguinate build/sample
python3 -B harness/transfer_check.py build/exsanguinate
node harness/compare_view.mjs build/exsanguinate build/sample
```

Set the environment variable **COMPARE_BASELINE** to an older executable to compare default JSON byte for byte. The browser check also verifies the embedded report, downloaded JSON, ambiguous evidence, renamed and moved functions, 64-bit addresses, annotation multiplicity, call navigation, later-page searches, layout from 320 to 1,280 pixels and markup rendered as text. It rejects malformed projects and extra flags and checks that the page makes no network requests.

This is a read-only review of Exsanguinate v1 comparisons. No Ghidra session database, interactive match acceptance or external timing comparison is involved.
