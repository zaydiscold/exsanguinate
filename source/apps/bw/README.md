# Bloodwork (`bw`)

Bloodwork is a headless reverse-engineering tool written in Blood. It reimplements useful parts of Ghidra and measures where it wins and loses against independent tools.

The current loader slice prints executable headers and sections for ELF64, Mach-O 64, and PE files. `symbols` lists ELF symbol-table rows, Mach-O dyld export names and linked libraries, and PE imports:

```sh
blood-dev build apps/bw
./bw info /bin/ls
./bw symbols /bin/ls
```

ELF and Mach-O export addresses are not normalized in this listing. The PE export-directory reader, arm64e chained fixups, and JSON output remain stage 1 work.
