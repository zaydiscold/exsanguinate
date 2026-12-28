# Blood findings

Exsanguinate exercises Blood's compiler, standard library and binary format readers. Upstream [accepts issue reports and declines outside pull requests](https://github.com/anomalyco/blood#issues-and-license). A local candidate patch is distinct from an upstream fix.

## The count on 2026-12-28

Reports filed on Blood while building this and other programs, from [the public tracker](https://github.com/anomalyco/blood/issues?q=is%3Aissue+author%3Azaydiscold).

| Reported | Fixed | Open | Declined |
|---:|---:|---:|---:|
| **125** | **71** | 53 | 1 |

One bug in Ghidra itself also came out of comparing the two engines: [two neighbouring operations can get the same order number](https://github.com/NationalSecurityAgency/ghidra/issues/10668).

## Compiler checks on 2026-12-27

- [Optional fallback in a wildcard catch](docs/blood-regressions/README.md). Both versions of the fallback return the same value, but only the explicit early return triggers `silent_catch`. Reproduced on two development compilers and [reported as 9563](https://github.com/anomalyco/blood/issues/9563). A [local candidate](docs/blood-regressions/fix-report.md) passed 47 targeted compiler tests and warned on both wildcard forms. [The results and patch are on the issue](https://github.com/anomalyco/blood/issues/9563#issuecomment-8135306835).
- [Fresh profile warning](docs/lanes/profile-blood.md). A nine-line directory listing reproduces a stale profile warning in an unchanged build. Two copies of the same function receive different instrumentation hashes. The controlled runs returned correct results. [Reported upstream as 9397](https://github.com/anomalyco/blood/issues/9397).
- [Substring clone advice](docs/blood-split/README.md). Following the lint advice causes an ownership refusal. A [candidate change](docs/blood-split/fix.patch) passed 489 compiler lint tests, retained the ownership rule and removed the misleading advice on the sample. [Reported upstream as 10721](https://github.com/anomalyco/blood/issues/10721).
- [Generic vector shift](docs/blood-copy/README.md). The generic loop rejects a later assignment with a live view. The concrete and explicit-clone controls pass. [Issue 1273](https://github.com/anomalyco/blood/issues/1273#issuecomment-8129409736) covers a related generic shift. These cases do not establish a memory defect.

## Earlier reports

The [Bloodwork prototype notes](STATUS.md#findings-about-blood) describe eight submitted issues. Their tracker states below were checked on 2026-12-27. A closed issue can have several resolutions.

| Workflow | Report | State |
|---|---|---|
| Loop return checking | [5743](https://github.com/anomalyco/blood/issues/5743) | Closed |
| Diagnostics on a later read | [5832](https://github.com/anomalyco/blood/issues/5832) | Open |
| Loop profiling advice | [5971](https://github.com/anomalyco/blood/issues/5971) | Closed |
| Allocation cost on macOS | [5952](https://github.com/anomalyco/blood/issues/5952) | Open |
| ELF symbols and relocations | [5990](https://github.com/anomalyco/blood/issues/5990) | Open |
| PE exports | [5991](https://github.com/anomalyco/blood/issues/5991) | Open |
| Mach-O library size limits | [6010](https://github.com/anomalyco/blood/issues/6010) | Closed |
| PE delay imports | [6062](https://github.com/anomalyco/blood/issues/6062) | Closed |
