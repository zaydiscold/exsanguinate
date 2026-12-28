# Merge saved Version Tracking reviews

Save two or more reviews from the same [comparison](compare-view.md). Use the exact base and target snapshots that produced those reviews.

```sh
B=build/exsanguinate
"$B" review merge BASE.json TARGET.json analyst-a.review.json analyst-b.review.json \
  > merged.review.json 2> merge-errors.json
```

| Input decisions for a reciprocal match | Merge result |
| --- | --- |
| Only accepts | Accepted |
| Only rejects | Rejected |
| Omitted by every reviewer | Undecided, omitted from the merged review |
| Accept and reject | Undecided until explicitly resolved |

Omission does not cast a vote. Repeated votes agree regardless of how many times they appear across reviews. An accept and a reject always conflict, even if one choice has more votes. Both the merged review and the conflict report order rows by the numeric base address.

Use fresh output paths and check the exit status. The shell creates or truncates redirected files before the command starts.

## Resolve disagreements

Exit status 3 means the merge found unresolved conflicts. Stdout is empty and stderr contains one JSON document with `exsanguinate_review_conflicts: 1`, the two snapshot digests, and a `conflicts` array. Each row has `before`, `after`, `state: "undecided"`, and `choices: ["accept", "reject"]`. Conflict rows show only the disputed pairs.

Create `resolution.json` in the [version 1 review format](transfer.md#review-file). Copy `base_sha256` and `target_sha256` from the report, set `exsanguinate_review` to the integer `1`, and put one decision for each reported pair into `decisions`. This example accepts the pair at `0x20` and `0x120`.

```json
{"before":"0x20","after":"0x120","decision":"accept"}
```

Use `accept` or `reject` once per current conflict. A resolution must cover the entire conflict set and cannot change a pair the reviews already agree on or a pair they all omitted. The merge recomputes this set on every invocation. A changed conflict set invalidates the previous resolution. Reordering reviews or adding votes that leave the same conflict set preserves it.

```sh
B=build/exsanguinate
"$B" review merge BASE.json TARGET.json analyst-a.review.json analyst-b.review.json \
  --resolve resolution.json > merged.review.json &&
"$B" transfer BASE.json TARGET.json --review merged.review.json > reviewed.json
```

A successful merge writes an ordinary review document to stdout. Use it with `transfer --review` or as an input to another merge. Transfer still applies its annotation eligibility and ownership checks. The merge only reads snapshots and review files.

## Input checks

Both inputs must be valid v1 saved workbench projects for the same nonempty processor. The merge hashes the exact input bytes once per snapshot and checks both digests on every review and resolution. Whitespace changes invalidate the digest. All decisions must use canonical 64-bit hex addresses from the reciprocal matches recalculated for the two snapshots. A duplicate source or destination within one review, ambiguous project fields, or any malformed or stale review causes the command to fail with empty stdout. The projects, each input review, the resolution, and the successful merged review each have a 16 MiB limit.

## Reference and verification

Ghidra 12.0.3's Version Tracking workflow distinguishes available, accepted and rejected associations, and acceptance governs eligibility for markup. Exsanguinate uses those decisions for saved reciprocal function pairs and adds an offline review merge with a separate resolution file. The reference implementation is Apache-2.0 licensed. See [VTAssociationStatus](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/VersionTracking/src/main/java/ghidra/feature/vt/api/main/VTAssociationStatus.java), [AcceptMatchTask](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/VersionTracking/src/main/java/ghidra/feature/vt/gui/task/AcceptMatchTask.java), and [RejectMatchTask](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.0.3_build/Ghidra/Features/VersionTracking/src/main/java/ghidra/feature/vt/gui/task/RejectMatchTask.java).

The local harness constructs both snapshots and all decisions, compares the exact merged review and conflict-report bytes, and runs the result through native transfer.

```sh
python3 -I harness/review_merge_check.py build/exsanguinate
```
