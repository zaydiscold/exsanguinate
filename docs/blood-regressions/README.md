# `silent_catch` misses a wildcard arm when its optional fallback uses `?`

The DWARF string reader in Exsanguinate catches malformed UTF-8 and returns an
`Option`. During integration Blood warned when it used a wildcard catch. This
reduction adds an optional fallback and shows that the warning depends on how
the fallback is unwrapped. See `source/apps/sang/sourcemap_v5.blood` in
Exsanguinate for the production pattern.

A [candidate fix](fix.patch) passed [47 targeted compiler tests](fix-report.md) and corrected both forms in a locally rebuilt compiler. The upstream tracker is [Blood issue 9563](https://github.com/anomalyco/blood/issues/9563).

## Reproduce

Use the Blood compiler and standard library from the same source revision.
The runner copies std into a temporary workspace and keeps the store separate.

```sh
sh repro.sh /path/to/blood-source /path/to/blood
```

The [fixture](silent-catch-option.blood) uses `fallback?` in a wildcard catch.
The runner changes that expression to `fallback ?? return .None` for the first
control. The second control keeps the explicit return and names the one error
type in the catch pattern.

## Expected and observed

Both wildcard arms handle a UTF-8 error by returning the fallback or `.None`.
They should receive the same `silent_catch` finding. A catch naming only
`std.Malformed` should stay lint clean.

| Variant | Lint exit | Check exit | Native run exit |
| --- | ---: | ---: | ---: |
| Wildcard with `fallback?` | 0 | 0 | 0 |
| Wildcard with `fallback ?? return .None` | 1, `silent_catch` | 0 | 0 |
| Typed `std.Malformed` catch with `fallback ?? return .None` | 0 | 0 | 0 |

The native run checks three cases. Malformed UTF-8 with no fallback returns
`.None`. Malformed UTF-8 with a fallback returns that fallback. Valid UTF-8
returns the decoded length. All three variants behaved the same.

```text
probe/main.blood:5:16: warning lint[silent_catch] (probe.decode): catch-all arm drops the failure: it neither fails again, reports it, nor returns an error value | fix: name the failures this arm expects, and let the rest propagate or report them
```

Confirmed on macOS arm64 with [Blood dev 2be9cb62](https://github.com/anomalyco/blood/commit/2be9cb629007127ce459b0fe6cb4359863f5cc9d),
`blood 0.0.25 (#ce715ede, store vintage #e480e909)`.

## Where to look

`sc_keeps_failure` treats any `std.meta.ExprNode.Propagate` as preserving the
caught failure. The guide distinguishes `?` on an `Option`, which returns
`.None`, from `?` on a fallible call, which raises its error. An
`Option` early return has the same effect here as the explicit return in the
control. A fix should distinguish those two forms and retain coverage for a
catch that actually re-raises the failure.
[Lint rule](https://github.com/anomalyco/blood/blob/2be9cb629007127ce459b0fe6cb4359863f5cc9d/compiler/lint/rules/silent_catch.blood#L404-L429),
[language guide](https://github.com/anomalyco/blood/blob/2be9cb629007127ce459b0fe6cb4359863f5cc9d/docs/guide/effects.md#L43-L50).

## Upstream

[Blood issue 9563](https://github.com/anomalyco/blood/issues/9563) records the discrepancy. The [same three variants](development.txt) reproduced it on [bd28bc63](https://github.com/anomalyco/blood/commit/bd28bc63364d1681d5d28c0308e2476def75b0db), with a fresh store and that revision's standard library. [Other compiler checks](rechecks.md) cover the earlier reports.
