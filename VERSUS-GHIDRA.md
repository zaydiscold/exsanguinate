> Historical results from the first prototype. For the current build and measurements, see [Exsanguinate](README.md).

# Bloodwork versus Ghidra

## Listing one million AArch64 instructions

Input: the first 1,000,000 words of the code section of the Blood compiler (4,000,000 bytes, 1% of it zero words). Both tools decode every word and write its text to a file. Mac with an M4 Pro, macOS 27.2. The machine was busy with other builds (load average about 25), so read the times as rough.

| | Bloodwork | Ghidra 12.0.3 |
|---|---:|---:|
| Decode and print, only the loop | not timed apart | 8.8 to 9.8 s (3 passes in one warm process) |
| Whole process | 0.05 to 0.06 s (3 runs) | 39.2 s, start-up and all 3 passes |
| Peak memory | 24 MB | 1,100 MB |

Our whole process, start-up included, took under 1% of the time of Ghidra's best loop. Two things to keep in mind. Ghidra ran through `PseudoDisassembler`, the script interface for decoding without storing anything; it builds a full object for each instruction, which an analysis would go on to use, and ours builds only text. And this is a plain listing, not an analysis: it says nothing about finding functions or decompiling.

Agreement on those words, after ignoring spelling (letter case, spaces, number base, `hs`/`cs`, `lo`/`cc`, a shift by zero):

- 998,992 the same in mnemonic and operands.
- 1,006 where the two pick a different name for the same instruction (`mov`/`orr` 466, `bfi`/`bfm` 256, `cmp`/`negs` 123, `ushll`/`uxtl` 74, `ushll2`/`uxtl2` 64, `mov`/`dup` 23).
- 1 where Ghidra prints the raw bits of a floating-point constant and we print `-2.0`.
- 1 where Ghidra's text is wrong: it prints `0x2f07b7e0` as `bic v0.4H,#0xff` and leaves out the `lsl #8`. LLVM prints the shift, as we do.

Ghidra's `AppleSilicon` language was used. Commands:

```sh
analyzeHeadless DIR P1 -import words1m.bin -loader BinaryLoader -processor AARCH64:LE:64:AppleSilicon -noanalysis \
  -scriptPath harness/ghidra -postScript ListWords.java gh_words.txt -deleteProject
bw a64-words words1m.bin > bw_words.txt
python3 harness/ghidra_diff.py bw_words.txt gh_words.txt
```

## Function starts on whole programs

Ghidra 12.0.3 ran its normal automatic analysis on each thin file; its function list is the reference. Ours is `bw functions`: the starts the file lists itself, its symbols, its import stubs, and every direct call target.

| File | Ghidra | Bloodwork | In both | Only ours | Only Ghidra |
|---|---:|---:|---:|---:|---:|
| `ls`, x86-64 | 136 | 134 | 134 | 0 | 2 |
| `ls`, arm64e | 134 | 134 | 133 | 1 | 1 |
| `bash`, x86-64 | 1,816 | 1,807 | 1,807 | 0 | 9 |
| `bw`, arm64 (our own tool) | 595 | 589 | 589 | 0 | 6 |

- These files all carry the linker's list of function starts, which makes the job easy for both tools. A stripped ELF without unwind tables is the hard case; see the next section.
- The one start only we report, `0x100001570` in the arm64e `ls`, is a jump table in the code section, so it is a mistake of ours.
- The two Ghidra has alone in the x86-64 `ls` are blocks reached by a conditional jump that set up their own stack frame. The other 14 have not been looked at.
- Apart from Ghidra's own labels (`entry`, `thunk_FUN_...`), every name Ghidra gives is the same as ours.

Ghidra's whole run took 7.2 to 23.6 s and 506 to 1,115 MB. Those runs also build cross-references, stack frames and types, which `bw` does not do yet, so they are not set against our time.

## Function starts in stripped files

Four Linux shared libraries with no symbols, no unwind tables and almost no exports, so a function nobody calls directly has to be found from the code itself. The right answer comes from the same file before stripping: every function symbol, plus every direct call target. Only the `.text` section counts.

| File | Functions | Bloodwork right | missed | wrong | Ghidra right | missed | wrong | Ghidra with its gap search on, right | wrong |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A Blood program, x86-64 | 3,194 | 3,174 | 20 | 27 | 981 | 2,213 | 54 | 1,849 | 56 |
| A Blood program, AArch64 | 3,195 | 3,176 | 19 | 10 | 1,857 | 1,338 | 118 | 2,114 | 118 |
| 134 C functions, x86-64 | 136 | 129 | 7 | 1 | 4 | 132 | 0 | 4 | 0 |
| 134 C functions, AArch64 | 136 | 129 | 7 | 1 | 25 | 111 | 2 | 25 | 2 |

- These four files were not used while writing the code. The file that was (`bw` itself) gives 1,980 of 1,991 on x86-64 and 1,977 of 1,991 on AArch64.
- "Ghidra" is its normal automatic analysis. "Gap search" is its optional Aggressive Instruction Finder, off by default (`harness/ghidra/Aggressive.java`).
- Ghidra is careful here on purpose: it leaves unreached bytes alone, where we assume they are code. On a file with data between its functions our way would do worse, and that has not been measured.
- Both compilers behind these files are LLVM. GCC output, hand-written assembly and other languages have not been tried.
- `bw functions` took 1.8 s on the largest file and Ghidra's whole run 84 s, but Ghidra does much more in that time, so this is not a speed comparison.
- Reproduce with `harness/starts_truth.py` (the right answers) and `harness/starts_diff.py` (the comparison).

## Basic blocks and jump tables on whole programs

The same four files and the same Ghidra runs. A function counts as identical when every block start, block end and edge is the same. Blocks were split the same way on both sides before comparing.

| File | Functions in both | Identical | Jump tables, Ghidra | Same targets |
|---|---:|---:|---:|---:|
| `ls`, arm64e | 133 | 127 | 0 | 0 |
| `ls`, x86-64 | 134 | 126 | 3 | 3 |
| `bash`, x86-64 | 1,807 | 1,765 | 60 | 60 |
| `bw`, arm64 | 589 | 524 | 16 | 15 |

- One table in the arm64e `ls` (`0x100000960`, 92 entries) is found by us and not by Ghidra. One in `bw` (`0x1000007f4`) is found by Ghidra and not by us.
- Many of the differing functions come from calls that never return. The nine such callees that were opened by hand were all cases where Ghidra had it wrong. The remaining differences have not all been opened, so this is not a claim that we are right in every one.
- No times are given: Ghidra's analysis does more than `bw cfg`.
- Its decompiler has not been compared with ours yet.

## Cross-references on whole programs

`bw xrefs` against every reference Ghidra stores for an instruction, same files. Calls include jumps from one function to another, because Ghidra records those as calls. Left out: jumps inside a function, computed jumps and calls, stack references, and references into the block Ghidra makes up for external symbols (818 in `bash`, 20 and 22 in `ls`).

Data references are compared as pairs of function and address. The two tools often put the same address on different instructions: we name the one that works it out, Ghidra often the one that uses it.

| File | Calls, ours | Calls, Ghidra | In both | Data, ours | Data, Ghidra | In both |
|---|---:|---:|---:|---:|---:|---:|
| `ls`, arm64e | 300 | 290 | 290 | 380 | 358 | 338 |
| `ls`, x86-64 | 304 | 306 | 304 | 385 | 399 | 385 |
| `bash`, x86-64 | 10,712 | 10,717 | 10,705 | 6,862 | 7,326 | 6,861 |
| `bw`, arm64 | 4,548 | 4,549 | 4,548 | 2,585 | 2,570 | 2,309 |

- In a sample of 16 from `bash`, what Ghidra has and we do not was mostly addresses it reads out of pointers and tables in the file. We do not follow those yet. A few of its references are plain numbers that happen to look like addresses, such as `movabs rcx, 0x100000000`.
- The ten extra calls in the arm64e `ls` are in code behind the jump table Ghidra did not follow.
- The 276 extra data pairs in `bw` have been sampled, not explained one by one.
- We do not list pointers stored in data sections. Ghidra does; they are not part of this comparison.

## Earlier set-up measurements

The first shared input is a 2 KiB x86-64 ELF relocatable object compiled locally from a small C function. Its symbol and relocation rows were also checked against LLVM. Ghidra performed its normal automatic analysis; Blood printed loader metadata only. These measurements are useful setup evidence, not a direct performance comparison.

| Measure | Bloodwork | Ghidra 12.0.3 | Reproduction command | State |
|---|---:|---:|---|---|
| Ghidra headless startup and automatic analysis | Not measured with matching scope | 4.03 s, 421,707,776 byte max RSS | `/usr/bin/time -l /Applications/ghidra_12.0.3/support/analyzeHeadless <project-dir> BwProject -import /tmp/bw-fixture.o -overwrite` | Ghidra observed, not comparable |
| Blood loader listing time and memory | pending | pending | `/usr/bin/time -l /tmp/bw symbols /tmp/bw-fixture.o` plus matching Ghidra export script | Not measured |
| Bloodwork binary size | 294 KiB | Not applicable | `ls -lh /tmp/bw` | Measured |
| Functions found | see above | see above | `harness/functions_diff.py` | Measured on four files |
| Instruction decode agreement (AArch64) | 998,992 of 1,000,000 real words the same as Ghidra, mnemonic and operands | same | `harness/ghidra_diff.py` | Measured, see below |
| Instruction decode agreement (x86-64) | pending | pending | | Not measured |
| Functions decompiled | see `STATUS.md` | not measured | Ghidra `DecompileAll.java` on the same input | Not compared |

The ELF object was produced with:

```sh
printf 'extern int ext(int); int helper(int x) { return ext(x) + 1; }\n' | clang -target x86_64-unknown-linux-gnu -c -x c -o /tmp/bw-fixture.o -
```

Blood reported `.text` relocations at `0x0f` with kind 4 and `0x20` with kind 2. `llvm-objdump -t -r /tmp/bw-fixture.o` reported the matching offsets and architecture relocation names `R_X86_64_PLT32` and `R_X86_64_PC32`. This validates the decoded raw relocation fields for this fixture, not general relocation correctness.
