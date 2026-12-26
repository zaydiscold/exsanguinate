# Removing the clone suggested by lint breaks the same check

Found while integrating the native C printer on macOS arm64, 2026-12-26. Blood dev commit 5e11782fa23cbb42e7aa2c9231b1ef63ef774d2f, built from source using the 0.0.24 toolchain. The installed executable reports 0.0.24 (#97cb0731). The lint advice and access checker disagree about a substring passed to std.text.split.

The [eleven-line case](main.blood) trims a line, slices off its terminator and splits the slice. Running lint suggests removing the clone at the call. Applying that suggestion gives a view_escapes refusal at the same call. Moving the clone to the slice works. This can break builds that apply lint suggestions. The evidence establishes an invalid suggestion, without assuming which ownership rules should change.

## Reproduce

From the repository root, with BLOOD_TREE pointing at the matching checkout and blood-dev-head on PATH, run the following in zsh.

```sh
tmp=$(mktemp -d)
mkdir "$tmp/probe"
cp -R "$BLOOD_TREE/std" "$tmp/std"
cp docs/blood-split/main.blood "$tmp/probe/"
echo 'Workspace { members: ["std", "probe"] }' > "$tmp/workspace.blood"
echo 'Package { name: "splitprobe", entry: "splitprobe.main" }' > "$tmp/probe/package.blood"
cd "$tmp"
export BLOOD_DB="$tmp/db" BLOOD_OFFLINE=1 BLOOD_JOBS=2
blood-dev-head lint probe/
sed -i '' 's/stmt.clone()/stmt/' probe/main.blood
blood-dev-head lint probe/
sed -i '' 's/line.len - 1\]$/line.len - 1].clone()/' probe/main.blood
blood-dev-head lint probe/
```

Captured output for the [original](clone.txt), [suggestion](direct.txt), and [working alternative](owned.txt) is included. No project modules are required.
