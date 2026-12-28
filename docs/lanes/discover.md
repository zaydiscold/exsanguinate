# Function starts without a start table

Measured on macOS arm64 on 2026-12-28. Each result is hits / misses / extra starts. A hit requires the exact address of a defined text symbol. An extra is absent from that reference. None of these counts test the end of a function or the C listing.

## What changed

An empty Mach-O `LC_FUNCTION_STARTS` used to disable inference. The previous gap search also required ELF. The new search shares the native arm64 and x86-64 decoders across Mach-O, ELF and PE. Images with populated start or unwind tables keep the previous walk. The public entry point remains `bw.functions(im, bytes)`.

1. Reserve entry and file addresses before following any calls. Read regular Mach-O exports from the validated trie, ELF dynamic functions and PE exports. Exclude Mach-O data-in-code ranges.
2. Follow direct calls and supported register callbacks. Check initializer offsets, initializer pointers and adjacent, distinct pointers into executable regions. The Mach-O reader follows regular single-start 64-bit rebase chains in formats 2 and 6.
3. Follow local branches in both directions. A jump across a boundary can supply a tail target. The search checks both sides of conditional branches and rejects instruction interiors, overlap, truncation and candidates without a terminator. Failed guesses release all their bytes and discard their outgoing calls.
4. Check gaps in text for a section start, a frame setup, a return or an observed terminator followed by alignment padding. The patterns cover a subset of the AARCH64_LE and x86-64gcc pairs. Decoding an instruction and translating its arithmetic are separate checks. Discovery requires the former.

`analyze` writes `start_evidence`. The desk shows the reason beside each name. `entry`, `file` and `export` come from the image. `reachable-call` is a decoded direct call. `call-target`, `initial-callback`, `initializer`, `pointer-table`, `tail-branch`, `section-start`, `after-terminator`, `return-pattern` and `pattern` identify inferences. A call reached from a guessed root inherits uncertainty about that root.

Limits include unresolved indirect branches, unrelocated pointers, unsupported chained pointer formats, shared epilogues and code mixed with unmarked data. The search stops a speculative walk after 256 KiB of decoded bytes. A recognizable return can occur inside a function. A valid instruction sequence alone cannot prove ownership.

## Third pass, 2026-12-28

On libraries neither tool had seen, Exsanguinate now finds more functions than Ghidra but still reports more false starts. Of 12,133 addresses it found 11,813 with 255 false starts. Ghidra found 10,636 with 92.

Of the 255 false starts, 248 come from one build, arm64 at O0. The interpreter there computes its jump address, saves it on the stack and branches to a shared block that reloads it and jumps. The search missed that link and took 248 of the table's 249 distinct labels for functions. The rules stayed frozen after this result, so the failure stands in the score. Leaving out that one table would be a guess about the next library, not a measurement.

The [new blind manifest](discover-dispatch.json) was frozen before changing the search. It pins QuickJS 2024-01-13 with computed goto and libyaml 0.2.5 without computed goto, with 1,318 to 2,020 starts in each of eight builds. The manifest SHA-256 is `b5b18b9cc338f8b26bc699847887f8c41ef52a373ddb1f912dd3d284f3d80572`. The candidate is `build/parallel/discover3/exsanguinate`, SHA-256 `897b082be155d9b7727d641a0eaf0f0867670f9bf560c0e9a3f4926488b0998b`. The new blind set ran once after that freeze. The other four sets reuse headless listings after checking that each masked image has the same digest as before. Both listings were rescored, including those of the previous binary. The two original sets were used only for aggregate results.

### Counting starts by address

A dictionary keyed by symbol name keeps only the last of several private functions sharing a name. Discovery now groups the complete defined text symbol listing by offset, counting aliases once. The name mapping remains available for selecting functions by name. For older inputs, the scoring harness checks the unstripped text and name mapping before reconstructing offsets from the saved symbol log. The previous scores below agree with the original publication when using the old reference. This correction adds 60 development addresses, 23 vector and checksum addresses, 16 ordinary C addresses and none on the previous blind set.

The [complete comparison](discover-addresses.json) records each build with both references. Each table entry is hits / misses / extras. The by-address columns are the corrected results. A missing start has no observed discovery reason. “Misses alone” counts starts absent if only a single kind of evidence is retained. These counts overlap.

| Set | Exsanguinate by name | By address | Ghidra by name | By address |
|---|---:|---:|---:|---:|
| New blind | 11,747 / 320 / 321 | 11,813 / 320 / 255 | 10,570 / 1,497 / 158 | 10,636 / 1,497 / 92 |
| Previous blind | 6,749 / 110 / 0 | 6,749 / 110 / 0 | 6,527 / 332 / 130 | 6,527 / 332 / 130 |
| Development | 21,248 / 213 / 63 | 21,308 / 213 / 3 | 19,656 / 1,805 / 164 | 19,716 / 1,805 / 104 |
| Vector and checksum | 3,448 / 35 / 23 | 3,471 / 35 / 0 | 2,214 / 1,269 / 28 | 2,237 / 1,269 / 5 |
| Ordinary C | 2,900 / 156 / 106 | 2,916 / 156 / 90 | 2,204 / 852 / 38 | 2,220 / 852 / 22 |

### Previous binary, same listings rescored

| Set | Exsanguinate by name | By address | Ghidra by name | By address |
|---|---:|---:|---:|---:|
| Previous blind | 6,157 / 702 / 655 | 6,157 / 702 / 655 | 6,527 / 332 / 130 | 6,527 / 332 / 130 |
| Development | 20,926 / 535 / 68 | 20,986 / 535 / 8 | 19,656 / 1,805 / 164 | 19,716 / 1,805 / 104 |
| Vector and checksum | 3,449 / 34 / 23 | 3,472 / 34 / 0 | 2,214 / 1,269 / 28 | 2,237 / 1,269 / 5 |
| Ordinary C | 2,868 / 188 / 106 | 2,884 / 188 / 90 | 2,204 / 852 / 38 | 2,220 / 852 / 22 |

### By address and discovery evidence

#### New blind

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 2,020 / 0 / 248 | 2,018 / 2 / 0 |
| arm64-O1 | 1,229 / 89 / 1 | 883 / 435 / 24 |
| arm64-O2 | 1,224 / 94 / 1 | 878 / 440 / 22 |
| arm64-Os | 1,327 / 80 / 0 | 1,038 / 369 / 19 |
| x86_64-O0 | 2,020 / 0 / 1 | 2,018 / 2 / 0 |
| x86_64-O1 | 1,305 / 17 / 3 | 1,243 / 79 / 8 |
| x86_64-O2 | 1,310 / 11 / 1 | 1,239 / 82 / 10 |
| x86_64-Os | 1,378 / 29 / 0 | 1,319 / 88 / 9 |
| Total | 11,813 / 320 / 255 | 10,636 / 1,497 / 92 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 418 | 11,715 | 1 | 99.76% |
| `call-target` | 1,539 | 10,594 | 0 | 100.00% |
| `pattern` | 3,289 | 8,844 | 6 | 99.82% |
| `pointer-table` | 586 | 11,547 | 248 | 70.26% |
| `reachable-call` | 5,730 | 6,403 | 0 | 100.00% |
| `return-pattern` | 47 | 12,086 | 0 | 100.00% |
| `section-start` | 3 | 12,130 | 0 | 100.00% |
| `tail-branch` | 201 | 11,932 | 0 | 100.00% |

#### Previous blind

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 1,163 / 0 / 0 | 1,160 / 3 / 0 |
| arm64-O1 | 697 / 26 / 0 | 632 / 91 / 6 |
| arm64-O2 | 699 / 25 / 0 | 631 / 93 / 5 |
| arm64-Os | 797 / 22 / 0 | 742 / 77 / 2 |
| x86_64-O0 | 1,163 / 0 / 0 | 1,161 / 2 / 0 |
| x86_64-O1 | 712 / 12 / 0 | 701 / 23 / 6 |
| x86_64-O2 | 709 / 15 / 0 | 691 / 33 / 7 |
| x86_64-Os | 809 / 10 / 0 | 809 / 10 / 104 |
| Total | 6,749 / 110 / 0 | 6,527 / 332 / 130 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 157 | 6,702 | 0 | 100.00% |
| `call-target` | 1,205 | 5,654 | 0 | 100.00% |
| `pattern` | 1,923 | 4,936 | 0 | 100.00% |
| `pointer-table` | 24 | 6,835 | 0 | 100.00% |
| `reachable-call` | 3,234 | 3,625 | 0 | 100.00% |
| `return-pattern` | 5 | 6,854 | 0 | 100.00% |
| `tail-branch` | 201 | 6,658 | 0 | 100.00% |

#### Development

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 3,812 / 0 / 0 | 3,799 / 13 / 0 |
| arm64-O1 | 2,193 / 51 / 0 | 1,736 / 508 / 29 |
| arm64-O2 | 2,181 / 56 / 1 | 1,727 / 510 / 19 |
| arm64-Os | 2,411 / 51 / 1 | 2,009 / 453 / 12 |
| x86_64-O0 | 3,812 / 0 / 0 | 3,792 / 20 / 0 |
| x86_64-O1 | 2,228 / 20 / 0 | 2,131 / 117 / 18 |
| x86_64-O2 | 2,216 / 24 / 0 | 2,123 / 117 / 18 |
| x86_64-Os | 2,455 / 11 / 1 | 2,399 / 67 / 8 |
| Total | 21,308 / 213 / 3 | 19,716 / 1,805 / 104 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 515 | 21,006 | 2 | 99.61% |
| `call-target` | 2,463 | 19,058 | 0 | 100.00% |
| `pattern` | 2,009 | 19,512 | 1 | 99.95% |
| `pointer-table` | 3,820 | 17,701 | 0 | 100.00% |
| `reachable-call` | 11,961 | 9,560 | 0 | 100.00% |
| `return-pattern` | 23 | 21,498 | 0 | 100.00% |
| `tail-branch` | 517 | 21,004 | 0 | 100.00% |

#### Vector and checksum

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 456 / 0 / 0 | 454 / 2 / 0 |
| arm64-O1 | 423 / 7 / 0 | 21 / 409 / 0 |
| arm64-O2 | 421 / 9 / 0 | 20 / 410 / 0 |
| arm64-Os | 416 / 16 / 0 | 23 / 409 / 0 |
| x86_64-O0 | 466 / 0 / 0 | 460 / 6 / 0 |
| x86_64-O1 | 429 / 1 / 0 | 418 / 12 / 0 |
| x86_64-O2 | 429 / 1 / 0 | 418 / 12 / 3 |
| x86_64-Os | 431 / 1 / 0 | 423 / 9 / 2 |
| Total | 3,471 / 35 / 0 | 2,237 / 1,269 / 5 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 1,183 | 2,323 | 0 | 100.00% |
| `call-target` | 26 | 3,480 | 0 | 100.00% |
| `pattern` | 2,173 | 1,333 | 0 | 100.00% |
| `reachable-call` | 64 | 3,442 | 0 | 100.00% |
| `return-pattern` | 21 | 3,485 | 0 | 100.00% |
| `section-start` | 3 | 3,503 | 0 | 100.00% |
| `tail-branch` | 1 | 3,505 | 0 | 100.00% |

#### Ordinary C

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 476 / 0 / 0 | 466 / 10 / 0 |
| arm64-O1 | 309 / 38 / 0 | 173 / 174 / 7 |
| arm64-O2 | 309 / 39 / 0 | 174 / 174 / 6 |
| arm64-Os | 328 / 41 / 0 | 194 / 175 / 6 |
| x86_64-O0 | 470 / 0 / 0 | 395 / 75 / 0 |
| x86_64-O1 | 337 / 9 / 45 | 239 / 107 / 3 |
| x86_64-O2 | 329 / 19 / 45 | 233 / 115 / 0 |
| x86_64-Os | 358 / 10 / 0 | 346 / 22 / 0 |
| Total | 2,916 / 156 / 90 | 2,220 / 852 / 22 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 404 | 2,668 | 88 | 82.11% |
| `call-target` | 304 | 2,768 | 0 | 100.00% |
| `pattern` | 1,456 | 1,616 | 2 | 99.86% |
| `reachable-call` | 666 | 2,406 | 0 | 100.00% |
| `return-pattern` | 10 | 3,062 | 0 | 100.00% |
| `tail-branch` | 76 | 2,996 | 0 | 100.00% |

### How the search changed

* Before following table pointers, scan for direct call destinations and indexed transfers. Track address formation by ADRP plus ADD or ADR on arm64 and by RIP-relative LEA on x86-64. Match pointer loads used by indirect jumps, including a store and branch to a shared reload from the same stack slot. Keep indirect calls separate. A jump after an epilogue can be a tail call to a real callback.
* Suppress dispatch destinations during table and gap discovery. Code already occupied by a reached body stays occupied. An ordinary fallthrough vetoes a pointer guess. The scan can miss an addressing form or carry an address across an unrecognized register write. Adjacent tables without an independent reference are ambiguous.
* A direct call immediately before another independently called start suggests the callee does not return. Use that evidence to stop a walk from absorbing the next body. Frame setup after a call and restored frames before tail branches provide additional boundaries. A remaining direct call destination in Mach-O text can seed a `call-target` guess. It still has to decode without overlap to a terminator. The existing `reachable-call` label requires a call found during a walk.
* Reject a weak gap guess that branches back into the interior of an earlier body. A single shared epilogue can therefore hide a genuine start. No public discovery signature changed in this pass.

### Where the previous blind set lost starts

For each of the 702 earlier misses, read the preceding non-padding instruction in the unstripped disassembly. Count an independent direct call when a BL or CALL names the exact missing address. Compare that address with the saved headless and new native listings. The rows group symptoms. A preceding call alone does not establish non-return.

| Preceding instruction | Previous misses | Direct call targets | Found by Ghidra | Recovered |
|---|---:|---:|---:|---:|
| Call | 428 | 389 | 412 | 405 |
| Jump | 157 | 57 | 110 | 105 |
| Return | 97 | 72 | 90 | 78 |
| Other | 20 | 10 | 15 | 15 |
| Total | 702 | 528 | 627 | 603 |

The revised search lost 11 previous hits here, so the net gain was 592. It removed all 652 pointer extras and three gap extras. The original vector and checksum set lost one hit. Ordinary C gained 32 hits and retained 90 extras, of which 88 followed a terminator and two came from frames. That is 68 more extras than Ghidra.

### Checks

The assembly control puts an indirect jump table immediately next to a real callback table. It adds unused callbacks and a pointer into the first callback. The previous binary accepted two labels and one interior start and missed one callback on each processor. The revised binary found exactly six starts on each. A separate symbol control includes two private functions with the same name and an alias at one address.

The quick check with headless comparison and the previous binary took 15 seconds. The two small libraries scored 240 / 0 / 0 against 175 / 65 / 3. Default hinted output matched byte for byte for both commands on these builds and for `functions` on 16 larger development files. The package suites passed 69 and 78 tests including cached results. Build, stripped, 72 stripped variants, desk, 1,800 return comparisons and all 373 native flow matches passed. Lint returned nonzero with four warnings and 14 advisories, all in unchanged files.

## Reproduce

From the repository root, stage the two applications as packages for the isolated lane runner. The third pass used compiler revision `2b99255f1be4559374d97afedc34193628bab921` and the previous executable at `build/parallel/discover2/exsanguinate`. The runner queues compilation with two jobs. The headless comparison uses the machine-wide slot queue.

```sh
d=build/parallel/discover-reproduction
mkdir -p "$d"
cat > "$d/lane_app.py" <<'PY'
import sys
from pathlib import Path
root = Path.cwd()
sys.path.insert(0, str(root / "harness"))
import lane, build
tree = build.TOOLCHAINS / (build.TOOLCHAINS/'current-revision').read_text().strip()
lane.ROOT = Path(__file__).resolve().parent
stage = lane.ROOT / 'source'
build.stage(tree, stage)
for app in ('bw','sang'):
    target = stage / 'pkg' / app
    if not target.exists(): target.symlink_to(stage/'apps'/app)
lane.main()
PY
b="$d/exsanguinate"
python3 -B -I "$d/lane_app.py" bw test
python3 -B -I "$d/lane_app.py" sang test
python3 -B -I "$d/lane_app.py" sang run sang.main "$b"
python3 -B -I harness/discover_check.py "$b" --baseline build/parallel/discover2/exsanguinate --headless
python3 -B -I harness/stripped_check.py "$b"
python3 -B -I harness/stripped_variants.py "$b"
python3 -B harness/build_check.py "$b"
python3 -B harness/desk_check.py "$b"
python3 -B -I harness/return_check.py "$b"
python3 -B harness/native_flow_check.py "$b" --baseline build/parallel/discover2/exsanguinate
```

Use a new destination. To reproduce the third pass with the existing four reference directories and saved headless reports, run the following after staging the application above. The digest below identifies the measured executable. Pin a rebuilt executable independently if it differs. The first command builds the separate blind libraries from the pinned release archives. Skip it when using an existing freeze. A fresh measurement runs both listings on the new blind inputs once. A rescore checks the saved input digest and only runs the new native binary.

```sh
python3 -B -I harness/discover_corpus.py "$d" dispatch --freeze
digest=897b082be155d9b7727d641a0eaf0f0867670f9bf560c0e9a3f4926488b0998b
base=build/parallel/bench/discovery-address-reproduction
prev=build/parallel/discover2
saved=build/parallel/bench/discover-6781ca69
python3 -B -I harness/discover_corpus.py rescore "$prev/development" "$prev/dev-ghidra" "$base/development" "$b" "$digest"
python3 -B -I harness/discover_corpus.py rescore "$prev/blind" "$saved/blind/no-hints" "$base/blind" "$b" "$digest"
for group in v2 ordinary; do
    python3 -B -I harness/discover_corpus.py rescore "build/parallel/bench/$group" "$saved/$group/no-hints" "$base/$group" "$b" "$digest"
done
python3 -B -I harness/discover_corpus.py measure "$d/dispatch" "$base/dispatch" "$b" "$digest"
```

For a fresh checkout without saved listings, rebuild `development` and `blind` with the same freeze command and follow the [original protocol](../heldout.md) for the two other sets. Use `measure` on each source directory instead of `rescore`. To compare binary versions, first measure the previous executable on those development inputs and pass its `no-hints` directory to `rescore`. The results are in `evidence.json` in each rescore directory and under `no-hints` for a new measurement.

## Second pass, historical name-based scores

The first two sets are now development history. Their individual missed and extra addresses were left unopened. A separate [blind set](discover-blind.json) was frozen before any rule changes. The release archives, file lists, compiler version and hashes of the stripped files, reference maps and text bytes are in the two manifests.

* [Development](discover-development.json) combines SQLite 3.46.1 with full-text search and spatial indexes, Brotli 1.1.0, bzip2 1.0.8, utf8proc 2.9.0 and the wide string and callback sort routines in picolibc 1.8.8. These exercise parsers, switches, hashing, compression, strings, wide characters, comparator calls and private helpers. The eight linked images contain 2,236 to 3,786 reference addresses each, 21,461 across builds.
* [Blind](discover-blind.json) combines Lua 5.4.7 without its two command programs and cJSON 1.7.18. It contains 723 to 1,163 starts per build. The manifest SHA-256 is `54507b56066d2c66c1976bda138dabd03dd843ce5087a949ac1b563ebd420e3d`.
* Both use Homebrew Clang 23.1.8, GNU C11, disabled builtins, no exports and the same reference and hint masking as the [original judge](../heldout.md). The candidate SHA-256 is `6781ca69d4942ea785612fb079b5b408f4ccb50e6445ac788f8339a86bfba331`. The new set was measured once at the end. The two earlier sets were measured a second time, with fresh headless imports. Each native measurement asked for the extra evidence column in the same invocation.

### Results across eight builds

| Set | First pass | Revised | Ghidra 12.0.3 |
|---|---:|---:|---:|
| Development | 20,082 / 1,379 / 971 | 20,926 / 535 / 68 | 19,656 / 1,805 / 164 |
| Blind | Unmeasured | 6,157 / 702 / 655 | 6,527 / 332 / 130 |
| Vector and checksum | 3,406 / 77 / 32 | 3,449 / 34 / 23 | 2,214 / 1,269 / 28 |
| Ordinary C | 2,506 / 550 / 594 | 2,868 / 188 / 106 | 2,204 / 852 / 38 |

Ordinary C gained 362 hits and lost 488 extras, an 82% reduction. It still had 68 more extras than Ghidra. Of 106 extras, 88 followed a terminator, 16 came from calls and two came from frames. The two optimized x86-64 builds at O1 and O2 accounted for 90 extras together. The vector and checksum set gained 43 hits and lost nine extras. Both comparisons are second runs. Only the third set was blind.

### Blind result and remaining limitation

The blind run fell short. It found 370 fewer starts and produced 525 more extras than Ghidra. The pointer evidence had 3.55% precision here after 100% in development. All 652 pointer extras were destinations in a single computed-goto dispatch table per build. A genuine relocation can point to an instruction inside a function.

This check used only saved output after the run. In the unstripped image, take the 83 little-endian words of eight bytes at the dispatch table symbol, retaining the low 36 target bits of each chained rebase. Intersect them with pointer extras strictly inside the interpreter function up to the next text symbol. The intersections in build order were 83, 83, 83, 72, 83, 83, 83 and 82. The source declares the entries as addresses of labels and jumps through the table. The other three extras came after a terminator. No rule changed after the blind run.

### Why false starts fell

The earlier implementation produced 971 extras on the new development libraries. The revised one produced 68 and found 844 more real starts. The table assigns each extra to the first matching row. It uses the original symbol listing, the discovery evidence, conditional destinations from disassembly, then case addresses reconstructed from relative tables. The categories describe observed evidence and do not prove that a single change accounts for each difference.

| Evidence on development inputs | Before | After |
|---|---:|---:|
| Text symbol omitted by the name-keyed reference | 60 | 60 |
| Inferred pointer in ordinary data | 278 | 0 |
| Conditional branch destination | 517 | 0 |
| Switch table destination | 101 | 0 |
| Other | 15 | 8 |

The 60 reference omissions are distinct addresses of same-named static functions in different translation units. The original reference stores the last address for each name. All 60 still count as extras in the official scores below. In the new result 58 came from direct calls and two from frames. The check against the complete symbol listing was confined to development inputs.

* A number that happens to fall in text no longer counts as a pointer on Mach-O with chained fixups unless the loader rebases its slot. Relative initializer offsets still work.
* Direct conditional destinations and fallthroughs can belong to a body that was never fully decoded. A preliminary scan keeps these addresses out of the gap search, including frame setups delayed until after an early exit. It cannot create a function.
* Recognized arm64 byte and halfword dispatch tables and Mach-O signed 32-bit jump tables identify more case blocks to leave alone. Unknown table shapes remain a source of uncertainty.
* To recover starts after tail transfers and padding, the Mach-O gap search also checks frame setup sequences without a preceding return. Every candidate must still decode to a terminator without overlap. These checks apply only to inference.

The quick check plants decodable switch cases and a pair of address-shaped integers beside a genuine relocation. The original search accepted three extra starts on each processor. The revised search accepts only the root. With the small libraries, ELF and PE controls, baseline and headless comparison, the check took 13 seconds. The large development set is separate.

### Reading the scores

All build rows are hits / misses / extras. `functions FILE --evidence` appends the evidence to each line. The normal output stays unchanged. Callers of `print_functions` now pass a third Boolean argument. Use `false` for the original format. Each `Image.islands` entry now includes the data kind after its address and size. The [per-build evidence](discover-evidence.json) contains both engines' counts. A missed address has no evidence. In each evidence table, “Misses alone” is the number of reference starts absent if only that kind is retained. These misses overlap and must not be added. Precision is hits divided by hits plus extras. Ghidra's address listing supplies no comparable reason labels.

### Before, development

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 3,783 / 3 / 34 | 3,773 / 13 / 26 |
| arm64-O1 | 2,028 / 215 / 201 | 1,735 / 508 / 30 |
| arm64-O2 | 2,004 / 232 / 197 | 1,726 / 510 / 20 |
| arm64-Os | 2,284 / 176 / 118 | 2,007 / 453 / 14 |
| x86_64-O0 | 3,731 / 55 / 111 | 3,766 / 20 / 26 |
| x86_64-O1 | 2,001 / 246 / 107 | 2,130 / 117 / 19 |
| x86_64-O2 | 1,968 / 271 / 120 | 2,122 / 117 / 19 |
| x86_64-Os | 2,283 / 181 / 83 | 2,397 / 67 / 10 |
| Total | 20,082 / 1,379 / 971 | 19,656 / 1,805 / 164 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 790 | 20,671 | 356 | 68.94% |
| `pattern` | 3,458 | 18,003 | 45 | 98.72% |
| `pointer-table` | 3,822 | 17,639 | 278 | 93.22% |
| `reachable-call` | 11,738 | 9,723 | 58 | 99.51% |
| `return-pattern` | 47 | 21,414 | 234 | 16.73% |
| `tail-branch` | 227 | 21,234 | 0 | 100.00% |

### Development

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 3,786 / 0 / 27 | 3,773 / 13 / 26 |
| arm64-O1 | 2,141 / 102 / 2 | 1,735 / 508 / 30 |
| arm64-O2 | 2,122 / 114 / 2 | 1,726 / 510 / 20 |
| arm64-Os | 2,353 / 107 / 3 | 2,007 / 453 / 14 |
| x86_64-O0 | 3,786 / 0 / 27 | 3,766 / 20 / 26 |
| x86_64-O1 | 2,179 / 68 / 1 | 2,130 / 117 / 19 |
| x86_64-O2 | 2,163 / 76 / 2 | 2,122 / 117 / 19 |
| x86_64-Os | 2,396 / 68 / 4 | 2,397 / 67 / 10 |
| Total | 20,926 / 535 / 68 | 19,656 / 1,805 / 164 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 745 | 20,716 | 6 | 99.20% |
| `pattern` | 4,120 | 17,341 | 4 | 99.90% |
| `pointer-table` | 3,822 | 17,639 | 0 | 100.00% |
| `reachable-call` | 11,962 | 9,499 | 58 | 99.52% |
| `return-pattern` | 43 | 21,418 | 0 | 100.00% |
| `tail-branch` | 234 | 21,227 | 0 | 100.00% |

### Blind, third set

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 1,142 / 21 / 83 | 1,160 / 3 / 0 |
| arm64-O1 | 610 / 113 / 83 | 632 / 91 / 6 |
| arm64-O2 | 612 / 112 / 83 | 631 / 93 / 5 |
| arm64-Os | 698 / 121 / 72 | 742 / 77 / 2 |
| x86_64-O0 | 1,142 / 21 / 83 | 1,161 / 2 / 0 |
| x86_64-O1 | 622 / 102 / 84 | 701 / 23 / 6 |
| x86_64-O2 | 619 / 105 / 84 | 691 / 33 / 7 |
| x86_64-Os | 712 / 107 / 83 | 809 / 10 / 104 |
| Total | 6,157 / 702 / 655 | 6,527 / 332 / 130 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 246 | 6,613 | 3 | 98.80% |
| `pattern` | 2,733 | 4,126 | 0 | 100.00% |
| `pointer-table` | 24 | 6,835 | 652 | 3.55% |
| `reachable-call` | 3,089 | 3,770 | 0 | 100.00% |
| `return-pattern` | 9 | 6,850 | 0 | 100.00% |
| `tail-branch` | 56 | 6,803 | 0 | 100.00% |

### Vector and checksum, second run

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 446 / 0 / 10 | 444 / 2 / 10 |
| arm64-O1 | 423 / 7 / 0 | 21 / 409 / 0 |
| arm64-O2 | 421 / 9 / 0 | 20 / 410 / 0 |
| arm64-Os | 418 / 14 / 0 | 23 / 409 / 0 |
| x86_64-O0 | 453 / 0 / 13 | 447 / 6 / 13 |
| x86_64-O1 | 429 / 1 / 0 | 418 / 12 / 0 |
| x86_64-O2 | 429 / 1 / 0 | 418 / 12 / 3 |
| x86_64-Os | 430 / 2 / 0 | 423 / 9 / 2 |
| Total | 3,449 / 34 / 23 | 2,214 / 1,269 / 28 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 1,186 | 2,297 | 0 | 100.00% |
| `pattern` | 2,199 | 1,284 | 0 | 100.00% |
| `reachable-call` | 41 | 3,442 | 23 | 64.06% |
| `return-pattern` | 20 | 3,463 | 0 | 100.00% |
| `section-start` | 3 | 3,480 | 0 | 100.00% |

### Ordinary C, second run

| Build | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|
| arm64-O0 | 468 / 0 / 8 | 458 / 10 / 8 |
| arm64-O1 | 310 / 37 / 0 | 173 / 174 / 7 |
| arm64-O2 | 310 / 38 / 0 | 174 / 174 / 6 |
| arm64-Os | 330 / 39 / 0 | 194 / 175 / 6 |
| x86_64-O0 | 462 / 0 / 8 | 387 / 75 / 8 |
| x86_64-O1 | 322 / 24 / 45 | 239 / 107 / 3 |
| x86_64-O2 | 319 / 29 / 45 | 233 / 115 / 0 |
| x86_64-Os | 347 / 21 / 0 | 346 / 22 / 0 |
| Total | 2,868 / 188 / 106 | 2,204 / 852 / 38 |

| Evidence | Hits | Misses alone | Extras | Precision |
|---|---:|---:|---:|---:|
| `after-terminator` | 451 | 2,605 | 88 | 83.67% |
| `pattern` | 1,720 | 1,336 | 2 | 99.88% |
| `reachable-call` | 660 | 2,396 | 16 | 97.63% |
| `return-pattern` | 11 | 3,045 | 0 | 100.00% |
| `tail-branch` | 26 | 3,030 | 0 | 100.00% |

## Quick check

One library has 18 functions, an initializer, a table, recursive discovery through calls and a switch. A second has 12 functions and no initializer or pointer table. Both are linked without exports, stripped, then masked. The check compares text addresses and bytes before scoring. Separate cases exercise public exports, ELF and PE calls into existing code, invalid tails and a callee reachable only through a rejected guess. The output labels use `s` for the 18 functions and `l` for the 12. Each reference set also loses one start and gains two false ones in a scoring control.

| Build | Exsanguinate, 18 | Ghidra 12.0.3, 18 | Exsanguinate, 12 | Ghidra 12.0.3, 12 |
|---|---:|---:|---:|---:|
| arm64-O0 | 18 / 0 / 0 | 18 / 0 / 0 | 12 / 0 / 0 | 11 / 1 / 0 |
| arm64-O1 | 18 / 0 / 0 | 8 / 10 / 0 | 12 / 0 / 0 | 2 / 10 / 1 |
| arm64-O2 | 18 / 0 / 0 | 8 / 10 / 0 | 12 / 0 / 0 | 2 / 10 / 1 |
| arm64-Os | 18 / 0 / 0 | 8 / 10 / 0 | 12 / 0 / 0 | 2 / 10 / 1 |
| x86_64-O0 | 18 / 0 / 0 | 18 / 0 / 0 | 12 / 0 / 0 | 12 / 0 / 0 |
| x86_64-O1 | 18 / 0 / 0 | 18 / 0 / 0 | 12 / 0 / 0 | 11 / 1 / 0 |
| x86_64-O2 | 18 / 0 / 0 | 18 / 0 / 0 | 12 / 0 / 0 | 10 / 2 / 0 |
| x86_64-Os | 18 / 0 / 0 | 18 / 0 / 0 | 12 / 0 / 0 | 11 / 1 / 0 |
| Total | 144 / 0 / 0 | 114 / 30 / 0 | 96 / 0 / 0 | 61 / 35 / 3 |

The full and stripped copies with hints gave byte-identical default `functions` and `analyze` output against the first pass across all 16 quick builds. Default `functions` also matched on all 16 full and stripped development files. The two packages passed 69 and 78 tests. The build, stripped, 72 stripped variants, desk and return checks passed, including 1,800 return comparisons. Native flow retained all 373 matches, with no gains. Lint reported four warnings and 14 advisories on unchanged lines.

## First pass, historical results

The implementation was frozen before measuring either set. The judge ran once per set in new directories, using all eight configurations and fresh headless imports. The candidate SHA-256 was `fba10f64042a15af5dbdd5325f06c11796628a69cb05df46260c97a6d5b4a27b`. Only the in-process binary pin changed. The original judge, reference symbols, manifests and previous results were left in place.

### Vector and checksum

| Build | Reference | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|---:|
| arm64-O0 | 446 | 446 / 0 / 10 | 444 / 2 / 10 |
| arm64-O1 | 430 | 424 / 6 / 1 | 21 / 409 / 0 |
| arm64-O2 | 430 | 422 / 8 / 1 | 20 / 410 / 0 |
| arm64-Os | 432 | 421 / 11 / 4 | 23 / 409 / 0 |
| x86_64-O0 | 453 | 447 / 6 / 13 | 447 / 6 / 13 |
| x86_64-O1 | 430 | 416 / 14 / 1 | 418 / 12 / 0 |
| x86_64-O2 | 430 | 408 / 22 / 1 | 418 / 12 / 3 |
| x86_64-Os | 432 | 422 / 10 / 1 | 423 / 9 / 2 |
| Total | 3483 | 3406 / 77 / 32 | 2214 / 1269 / 28 |

### Ordinary C

| Build | Reference | Exsanguinate | Ghidra 12.0.3 |
|---|---:|---:|---:|
| arm64-O0 | 468 | 467 / 1 / 9 | 458 / 10 / 8 |
| arm64-O1 | 347 | 289 / 58 / 150 | 173 / 174 / 7 |
| arm64-O2 | 348 | 291 / 57 / 135 | 174 / 174 / 6 |
| arm64-Os | 369 | 310 / 59 / 22 | 194 / 175 / 6 |
| x86_64-O0 | 462 | 385 / 77 / 9 | 387 / 75 / 8 |
| x86_64-O1 | 346 | 223 / 123 / 132 | 239 / 107 / 3 |
| x86_64-O2 | 348 | 229 / 119 / 133 | 233 / 115 / 0 |
| x86_64-Os | 368 | 312 / 56 / 4 | 346 / 22 / 0 |
| Total | 3056 | 2506 / 550 / 594 | 2204 / 852 / 38 |
