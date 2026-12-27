#!/bin/sh
# sh repro.sh BLOOD_CHECKOUT [BLOOD_COMPILER] [plain|trace|control]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tree=$(cd "${1:?pass a Blood checkout}" && pwd)
compiler=$(command -v "${2:-blood-dev-head}")
case "$compiler" in /*) ;; *) compiler=$PWD/$compiler ;; esac
mode=${3:-plain}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd)
mkdir -p "$tmp/work/probe" "$tmp/profile"
cp -R "$tree/std" "$tmp/work/"
cp "$here/main.blood" "$tmp/work/probe/"
cd "$tmp/work"
printf '%s\n' 'Workspace { members: ["std", "probe"] }' > workspace.blood
printf '%s\n' 'Package { name: "probe", entry: "probe.main", caps: [.Fs] }' > probe/package.blood
export BLOOD_DB="$tmp/db" BLOOD_CACHE_DIR="$tmp/cache" BLOOD_OFFLINE=1
export BLOOD_JOBS=2 BLOOD_NO_VERDICT_CACHE=1 BLOOD_OBJ_CACHE=0
unset BLOOD_CC LLVM_PROFILE_FILE
case "$mode" in
    plain) ;;
    trace|control)
        mkdir "$tmp/$mode"
        cp "$here/trace.py" "$tmp/$mode/clang"
        chmod +x "$tmp/$mode/clang"
        export BLOOD_CC="$tmp/$mode/clang"
        ;;
    *) echo 'expected plain, trace or control' >&2; exit 2 ;;
esac
"$compiler" --version
/usr/bin/clang --version
xcrun llvm-profdata --version
shasum -a 256 probe/main.blood > "$tmp/source.sha256"
"$compiler" build probe.main --release --opt 3 --pgo "generate=$tmp/profile" -o "$tmp/gen"
"$tmp/gen"
xcrun llvm-profdata merge "$tmp/profile/"*.profraw -o "$tmp/merged.profdata"
for file in "$tmp/profile/"*.profraw "$tmp/merged.profdata"; do
    echo "Profile $(basename "$file")"
    xcrun llvm-profdata show --counts --function='std.list_into$' "$file"
done
"$compiler" build probe.main --release --opt 3 --pgo "use=$tmp/merged.profdata" -o "$tmp/use"
"$tmp/use"
shasum -a 256 -c "$tmp/source.sha256"
if [ "$mode" = trace ]; then
    for kind in owner mirror; do
        cmp "$tmp/trace/$kind-generate.ll" "$tmp/trace/$kind-use.ll"
        echo "$kind IR is identical for generate and use"
        cat "$tmp/trace/$kind.hash"
    done
elif [ "$mode" = control ]; then
    for stage in generate use; do
        test -s "$tmp/control/mirror-$stage.ll"
        echo "Replaced mirror definition with a declaration for $stage"
    done
fi
