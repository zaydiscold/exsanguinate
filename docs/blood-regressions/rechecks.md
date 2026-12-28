# Compiler rechecks on 2026-12-27

macOS 27.2.1 arm64. The installed `blood-dev-head` resolved to
[2be9cb62](https://github.com/anomalyco/blood/commit/2be9cb629007127ce459b0fe6cb4359863f5cc9d),
which matched its local std source checkout. The executable printed
`blood 0.0.25 (#ce715ede, store vintage #e480e909)`. GitHub `dev` advanced
during triage. The branch check at [aeb7ecb5](https://github.com/anomalyco/blood/compare/2be9cb629007127ce459b0fe6cb4359863f5cc9d...aeb7ecb59844eafce33d6de8811efe05df57135f)
showed 65 commits after the pinned revision. The lint rule implicated in the
new repro had blob `92c5852e464c1ac1b471daac155aef3aff5fc7d8` at both revisions.
That comparison is source evidence.

## Existing reports

| Case | Pinned result |
| --- | --- |
| [Generic vector shift, 1273](https://github.com/anomalyco/blood/issues/1273#issuecomment-8129409736) | Isolated `harness/copy_probe.py --first direct`. Both generic checks returned 1 with `live_view`. Concrete `u64` and explicit clone each passed twice. |
| [Substring clone advice, related to 2719](https://github.com/anomalyco/blood/issues/2719#issuecomment-8129406799) | All three diagnostics matched `docs/blood-split/` exactly. `lint --fix` left the source byte-identical. The copy-at-call and copy-at-slice variants checked and ran. Removing the copy returned 1 with `view_escapes`. |
| [Tail `while true`, 5743](https://github.com/anomalyco/blood/issues/5743) | The original still returns `type_mismatch`, now at the loop, with a hint explaining its unit type and suggesting `loop { ... }`. Replacing only `while true` with `loop` passed `check`. This confirms the diagnostic fix described by the closed report. |
| [Later read of an Option, 5832](https://github.com/anomalyco/blood/issues/5832) | The original returned 1 and emitted five diagnostics on this build, one `live_view` plus four `view_escapes`. The original report had four. Removing the later read, moving it above `out.push`, and adding the clone each passed `check`. This is the existing report's case. |
| [Fresh PGO warning, 9397](https://github.com/anomalyco/blood/issues/9397) | `docs/blood-pgo/repro.sh` in plain mode exited 0. Both binaries returned 0 with the original source digest. Apple Clang and LLVM profdata 21.0.0, raw and merged hash `0x00860b4e204c806f`. The build still flagged `std.list_into` stale with a bound of 184 and 338 unprofiled functions across 14/28 units. |

## Other port patterns checked

- A typed catch over both variants of one error enum left one struct error for
  a final catch-all. String interpolation in that final arm checked and the
  four native cases returned the expected values. A separate cross-type
  or-pattern with a scalar guard also checked and ran. These controls support
  the documented catch semantics.
- A reduced history writer using `AtomicFile.into_parts`, deferred removal and
  `Fs.link_os` showed `needless_clone` on two `OsPath` copies. Both copies
  could be removed as advised. Both variants linted, linked, published and
  removed a small test file in a disposable workspace. This does not reproduce
  the substring lint problem.
- Linting the entire legacy `apps/bw/` package hit `service_wiring` at its
  declared `main`. A two-app reproduction reproduced the refusal after the
  second app declared the first as a dependency. The independent-app control
  passed whether linted together or separately. The second app's native run
  also passed with the dependency present. Checking or running the dependent-on
  app on its own still produced the refusal. The packages guide documents the
  root distinction. The wording about moving the provider to `main` is
  misleading in this case, but the behavior belongs with existing reports
  about a workspace dependency's entry and related diagnostics.
  [Packages guide](https://github.com/anomalyco/blood/blob/2be9cb629007127ce459b0fe6cb4359863f5cc9d/docs/guide/packages.md#L26),
  [issue 1180](https://github.com/anomalyco/blood/issues/1180),
  [issue 8059](https://github.com/anomalyco/blood/issues/8059).

## Follow-up on the development compiler

The local `blood-dev-head` command moved to [the next development snapshot](https://github.com/anomalyco/blood/commit/2b99255f1be4559374d97afedc34193628bab921). The compiler identified itself as Blood 0.0.25, build `#a8bfe560`. The stable seed stayed at 0.0.24. A clean, isolated Exsanguinate build passed all 351 tests and targeted lint using the development compiler with its own standard library. The [three original cases](dev-release.txt) still showed the wildcard diagnostic discrepancy.

The [release](../progress.md#build-identity) uses a separate, pinned compiler with its matching standard library. The local candidate patch was tested in a private copy and is absent from both installations.
