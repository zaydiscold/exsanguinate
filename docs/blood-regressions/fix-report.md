# Blood 9563 candidate

[Issue 9563](https://github.com/anomalyco/blood/issues/9563) concerns a wildcard catch that silently substitutes an optional fallback. The old rule accepted every postfix `?` as evidence of failure handling. The [patch](fix.patch) includes Blood source context and uses the [Blood MIT license](../../LICENSE-BLOOD.txt). It uses the checked graph to recognize a switch that rebuilds the matching empty variant at the same expression. It still visits the operand for reporting or real failure propagation. Without checked evidence the rule keeps its previous behavior.

Tested on macOS arm64 in a private `git archive` of `aeb7ecb59844eafce33d6de8811efe05df57135f` with the matching Blood 0.0.25 binary (`#8e518d6f`), local std, private stores, offline mode and two jobs through the Blood slot. `git apply --check --whitespace=error` passed. Applying the patch to freshly extracted files reproduced the tested files byte for byte.

## Evidence

- Before the fix the new native test failed on `fallback?` with `0 != 1`. Afterward, `blood test compiler/lint/silent_catch_tests.blood compiler/lint/landmines_tests.blood compiler/lint/cfg_facts_tests.blood` passed all 47 tests with no skips or refusals. The new tests cover sealed and draft subjects, a typed catch, a retry, a rethrow, a Result return and the unchecked fallback.
- Built `blood build --dev blood.drive.main -o "$tmp/blood-new"`. Ran the existing `sh repro.sh "$tree" "$compiler"` with each binary and the matching standard library. Both wildcard forms now emit the same single `lint[silent_catch]` at `probe/main.blood:5:16`. All six checks and native runs exited 0.

| Catch arm | Baseline lint exit | Patched lint exit |
| --- | ---: | ---: |
| Wildcard, `fallback?` | 0 | 1 |
| Wildcard, `fallback ?? return .None` | 1 | 1 |
| Typed, `fallback ?? return .None` | 0 | 0 |

A separate synthetic probe passed check and native execution. Only `xs.get_cloned(0)?` in a wildcard catch warned. A typed catch with `fallback?`, a fallible retry, an explicit rethrow and a fallible call returning an Option followed by an optional unwrap all stayed clean.

The matching bootstrap compiler passed `check` and `lint` on all three changed files with zero lint findings. This is a local candidate only. Full repository tests, CI ratchets and upstream review remain outstanding.
