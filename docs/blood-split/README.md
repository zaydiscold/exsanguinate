# Following `needless_clone` advice makes `std.text.split` fail the ownership check

Found while integrating the native C printer on macOS arm64, 2026-12-26. Blood dev commit 5e11782fa23cbb42e7aa2c9231b1ef63ef774d2f, built from source using the 0.0.24 toolchain. The installed executable reports 0.0.24 (#97cb0731). The lint advice and access checker disagree about a substring passed to std.text.split.

The [eleven-line case](main.blood) trims a line, removes the terminator and splits the remaining substring. Blood suggests removing `stmt.clone()` at the call. Following that advice by hand turns a passing program into a `view_escapes` error. Running `lint --fix` leaves the file byte-for-byte unchanged.

| Placement of the copy | Lint | Check | Run |
|---|---|---|---|
| [Original](clone.txt) · `split(stmt.clone(), " = ")` | Advice, exit 0 | Pass | Exit 0 |
| [Suggested edit](direct.txt) · `split(stmt, " = ")` | `view_escapes`, exit 1 | Same error | Skipped |
| [Working alternative](owned.txt) · `let stmt = line[0..line.len - 1].clone()` | Clean, exit 0 | Pass | Exit 0 |

An independent run matched all three saved diagnostics byte for byte. The suggested edit also failed with a fresh store. This establishes a problem with the advice. It leaves open whether the ownership checker should accept the borrowed substring.

## Reproduce

From the repository root, set `BLOOD_TREE` to the matching checkout and put `blood-dev-head` on `PATH`. Run this in macOS zsh. The store must sit outside the workspace. The middle lint command is expected to exit 1.

```sh
(
set -eu
example="$PWD/docs/blood-split"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/work/probe"
cd "$tmp/work"
cp -R "$BLOOD_TREE/std" std
cp "$example/main.blood" probe/
echo 'Workspace { members: ["std", "probe"] }' > workspace.blood
echo 'Package { name: "splitprobe", entry: "splitprobe.main" }' > probe/package.blood
export BLOOD_DB="$tmp/db" BLOOD_OFFLINE=1 BLOOD_JOBS=2
blood-dev-head lint probe/ > "$tmp/clone.txt" 2>&1
diff -u "$example/clone.txt" "$tmp/clone.txt"
blood-dev-head lint --fix probe/
cmp "$example/main.blood" probe/main.blood
blood-dev-head check probe/
blood-dev-head run splitprobe.main

sed -i '' 's/stmt.clone()/stmt/' probe/main.blood
rc=0
blood-dev-head lint probe/ > "$tmp/direct.txt" 2>&1 || rc=$?
cat "$tmp/direct.txt"
test "$rc" -eq 1
diff -u "$example/direct.txt" "$tmp/direct.txt"

sed -i '' 's/line.len - 1\]$/line.len - 1].clone()/' probe/main.blood
blood-dev-head lint probe/ > "$tmp/owned.txt" 2>&1
diff -u "$example/owned.txt" "$tmp/owned.txt"
blood-dev-head check probe/
blood-dev-head run splitprobe.main
echo 'All three diagnostics matched. Both working versions ran successfully.'
)
```

The example needs only the standard library. The commands run in a temporary directory and leave the original example untouched.
