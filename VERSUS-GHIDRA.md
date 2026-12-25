# Bloodwork versus Ghidra

The first shared input is a 2 KiB x86-64 ELF relocatable object compiled locally from a small C function. Its symbol and relocation rows were also checked against LLVM. Ghidra performed its normal automatic analysis; Blood printed loader metadata only. These measurements are useful setup evidence, not a direct performance comparison.

| Measure | Bloodwork | Ghidra 12.0.3 | Reproduction command | State |
|---|---:|---:|---|---|
| Ghidra headless startup and automatic analysis | Not measured with matching scope | 4.03 s, 421,707,776 byte max RSS | `/usr/bin/time -l /Applications/ghidra_12.0.3/support/analyzeHeadless <project-dir> BwProject -import /tmp/bw-fixture.o -overwrite` | Ghidra observed, not comparable |
| Blood loader listing time and memory | pending | pending | `/usr/bin/time -l /tmp/bw symbols /tmp/bw-fixture.o` plus matching Ghidra export script | Not measured |
| Bloodwork binary size | 294 KiB | Not applicable | `ls -lh /tmp/bw` | Measured |
| Functions found | pending | pending | Same x86-64 ELF and exported function inventory | Not measured |
| Instruction decode agreement | pending | pending | Differential harness against Capstone and LLVM | Not measured |
| Functions decompiled | pending | pending | Same input with Blood decompiler and Ghidra `DecompileAll.java` | Not measured |

The ELF object was produced with:

```sh
printf 'extern int ext(int); int helper(int x) { return ext(x) + 1; }\n' | clang -target x86_64-unknown-linux-gnu -c -x c -o /tmp/bw-fixture.o -
```

Blood reported `.text` relocations at `0x0f` with kind 4 and `0x20` with kind 2. `llvm-objdump -t -r /tmp/bw-fixture.o` reported the matching offsets and architecture relocation names `R_X86_64_PLT32` and `R_X86_64_PC32`. This validates the decoded raw relocation fields for this fixture, not general relocation correctness.
