# Function starts without a start table

Measured on macOS arm64 on 2026-12-28. Each result is hits / misses / extra starts. A hit requires the exact address of a defined text symbol. An extra is absent from that reference. None of these counts test the end of a function or the C listing.

## What changed

An empty Mach-O `LC_FUNCTION_STARTS` used to disable inference. The previous gap search also required ELF. The new search shares the native arm64 and x86-64 decoders across Mach-O, ELF and PE. Images with populated start or unwind tables keep the previous walk. The public entry point remains `bw.functions(im, bytes)`.

1. Reserve entry and file addresses before following any calls. Read regular Mach-O exports from the validated trie, ELF dynamic functions and PE exports. Exclude Mach-O data-in-code ranges.
2. Follow direct calls and supported register callbacks. Check initializer offsets, initializer pointers and adjacent, distinct pointers into executable regions. The Mach-O reader follows regular single-start 64-bit rebase chains in formats 2 and 6.
3. Follow local branches in both directions. A jump across a boundary can supply a tail target. The search checks both sides of conditional branches and rejects instruction interiors, overlap, truncation and candidates without a terminator. Failed guesses release all their bytes and discard their outgoing calls.
4. Check gaps in text for a section start, a frame setup, a return or an observed terminator followed by alignment padding. The patterns cover a subset of the AARCH64_LE and x86-64gcc pairs. Decoding an instruction and translating its arithmetic are separate checks. Discovery requires the former.

`analyze` writes `start_evidence`. The desk shows the reason beside each name. `entry`, `file` and `export` come from the image. `reachable-call` is a decoded direct call. `initial-callback`, `initializer`, `pointer-table`, `tail-branch`, `section-start`, `after-terminator`, `return-pattern` and `pattern` identify inferences. A call reached from a guessed root inherits uncertainty about that root.

Limits include unresolved indirect branches, unrelocated pointers, unsupported chained pointer formats, shared epilogues and code mixed with unmarked data. The search stops a speculative walk after 256 KiB of decoded bytes. A recognizable return can occur inside a function. A valid instruction sequence alone cannot prove ownership.

## Development programs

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

The full and stripped copies with hints gave byte-identical `functions` and `analyze` output against the previous release across all 16 builds. The check with both libraries, the controls, the baseline and one headless import took 16.5 seconds. The separate stripped ELF variants matched 72 of 72 with no extras. The aligned data island check matched four of four on both processors with no extras. The analysis package passed 69 tests and the CLI passed 78. Alias, desk and return checks passed, including 1,800 return comparisons. The native flow comparison retained the same 373 matches, with zero gains or losses. Package lint reported four warnings and 14 advisories in unchanged files.

## Held-out measurement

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

The first set gained 1,192 hits over Ghidra at a cost of four more extras. The second gained 302 hits at a cost of 556 more extras. In that set 550 of the 594 extras came from O1 and O2. On x86-64 in that set, Ghidra found more real starts at every optimization level. The zero extras on the two development libraries did not generalize. These results do not support treating guessed starts as authoritative. No search rules changed after this measurement.

## Reproduce

From the repository root, stage the two applications as packages for the isolated lane runner. The run above used revision `2b99255f1be4559374d97afedc34193628bab921` and the previous executable at `build/exsanguinate`. The runner queues compilation with two jobs. The headless comparison uses the machine-wide slot queue.

```sh
d=build/parallel/discover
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
python3 -B -I harness/discover_check.py "$b" --baseline build/exsanguinate --headless
python3 -B -I harness/stripped_check.py "$b"
python3 -B -I harness/stripped_variants.py "$b"
python3 -B harness/build_check.py "$b"
python3 -B harness/desk_check.py "$b"
python3 -B -I harness/return_check.py "$b"
python3 -B harness/native_flow_check.py "$b" --baseline build/exsanguinate
```

For a new measurement, supply an existing frozen input directory from the [held-out protocol](../heldout.md), a new destination under `build/parallel/bench` and the independently recorded candidate digest. Run once per input set. The two source directories for this measurement were `build/parallel/bench/v2` and `build/parallel/bench/ordinary`. Each invocation calls the original `no-hints` phase. No previous discovery outputs are copied.

```sh
cat > "$d/measure.py" <<'PY'
"""Run the frozen discovery judge with a specific candidate and fresh evidence."""
from pathlib import Path
import sys
import shutil
sys.path.insert(0, str(Path('harness').resolve()))
import heldout_check as h
base, dest, digest = sys.argv[1:]
src = Path(base)
out = Path(dest)
if shutil.disk_usage('/').free < 12 * 1024**3: raise SystemExit('disk')
binary = Path(__file__).with_name('exsanguinate')
assert h.digest(binary) == digest
out.mkdir(parents=True, exist_ok=False)
shutil.copy2(binary, out/'exsanguinate')
shutil.copy2(src/'manifest.json', out/'manifest.json')
for arch in h.ARCHES:
    for opt in h.OPTS:
        name = f'{arch}-{opt}'
        (out/name).mkdir()
        for file in ('stripped.dylib','stripped-text.bin','truth.json'):
            shutil.copy2(src/name/file, out/name/file)
        assert h.digest(out/name/'stripped-text.bin') == h.load(out/name/'truth.json')['stripped_text_sha256']
h.BW_HASH = digest
sys.argv = ['heldout_check.py', 'no-hints', '--folder', str(out), '--jobs', '1']
h.main()
PY
digest=fba10f64042a15af5dbdd5325f06c11796628a69cb05df46260c97a6d5b4a27b
for input in v2 ordinary; do
    python3 -B -I "$d/measure.py" "build/parallel/bench/$input" \
        "build/parallel/bench/new-run/$input" "$digest"
done
```
