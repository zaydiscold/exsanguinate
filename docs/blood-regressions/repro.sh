#!/bin/sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tree=$(cd "${1:?Pass the matching Blood source tree}" && pwd)
compiler=$(command -v "${2:-blood-dev-head}")
case "$compiler" in
    /*) ;;
    *) compiler=$PWD/$compiler ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd)
mkdir -p "$tmp/work/probe"
cp -R "$tree/std" "$tmp/work/std"
cd "$tmp/work"
printf '%s\n' 'Workspace { members: ["std", "probe"] }' > workspace.blood
printf '%s\n' 'Package { name: "probe", entry: "probe.main" }' > probe/package.blood
export BLOOD_DB="$tmp/store" BLOOD_CACHE_DIR="$tmp/cache" BLOOD_OFFLINE=1
export BLOOD_JOBS=2 BLOOD_NO_DAEMON=1 BLOOD_NO_VERDICT_CACHE=1

"$compiler" --version
for variant in question coalesce typed; do
    case "$variant" in
        question) cp "$here/silent-catch-option.blood" probe/main.blood ;;
        coalesce) sed 's/fallback?/fallback ?? return .None/' "$here/silent-catch-option.blood" > probe/main.blood ;;
        typed) sed -e 's/fallback?/fallback ?? return .None/' -e 's/_ =>/std.Malformed { .. } =>/' "$here/silent-catch-option.blood" > probe/main.blood ;;
    esac
    rc=0
    "$compiler" lint probe/ --no-color > "$tmp/lint.log" 2>&1 || rc=$?
    printf '%s lint exit %s\n' "$variant" "$rc"
    cat "$tmp/lint.log"
    "$compiler" check probe/ --no-color
    "$compiler" run probe.main
    printf '%s run exit 0\n' "$variant"
done
