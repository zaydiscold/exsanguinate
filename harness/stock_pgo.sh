#!/bin/zsh
# Usage: harness/stock_pgo.sh WORKDIR [GHIDRA_BUILD_DIR]
# WORKDIR contains newlangs.tsv and train/{arm64,x86_64}.bin. The build
# directory (default WORKDIR/gd2) contains cpp/ and the stock-judge reference.
set -euo pipefail
if (( $# < 1 || $# > 2 )); then
  print -u2 "usage: $0 WORKDIR [GHIDRA_BUILD_DIR]"
  exit 2
fi
work=${1:A}
dir=${2:-$work/gd2}
here=${0:A:h}
files=(address compression context float globalcontext loadimage marshal opcodes pcoderaw semantics slaformat sleigh sleighbase slghpatexpress slghpattern slghsymbol space translate xml multiprecision filemanage)
sources=()
for file in $files; do sources+=("$dir/cpp/$file.cc"); done
sources+=("$here/slajudge.cc")
tmp=$(mktemp -d "$dir/pgo.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

compile() {
  nice clang++ -std=c++11 -arch arm64 -O3 -I"$dir/cpp" -D__TERMINAL__ \
    "$1" "${sources[@]}" -lz -o "$2"
}

sweep() {
  local exe=$1 arch=$2 id row sla context
  case "$arch" in
    arm64) id=AARCH64:LE:64:v8A ;;
    x86_64) id=x86:LE:64:default ;;
  esac
  row=$(awk -F '\t' -v id="$id" '$3 == id {print; n++} END {exit n != 1}' "$work/newlangs.tsv") ||
    { print -u2 "Expected one language row for $id"; return 1; }
  IFS=$'\t' read -r sla context id <<< "$row"
  [[ -s "$sla" && -s "$work/train/$arch.bin" && -n "$context" ]] ||
    { print -u2 "Missing processor, training bytes or context for $arch"; return 1; }
  nice "$exe" "$sla" "$work/train/$arch.bin" 4096 sweep ${=context}
}

print "Building instrumented C++ judge"
compile -fprofile-instr-generate "$tmp/generate"
for arch in arm64 x86_64; do
  LLVM_PROFILE_FILE="$tmp/$arch.profraw" sweep "$tmp/generate" "$arch" > "$tmp/$arch.out"
  [[ -s "$tmp/$arch.out" && -s "$tmp/$arch.profraw" ]]
done
nice xcrun llvm-profdata merge "$tmp/arm64.profraw" "$tmp/x86_64.profraw" -o "$tmp/train.profdata"
print "Building profile-guided C++ judge"
compile "-fprofile-instr-use=$tmp/train.profdata" "$tmp/stock-pgo"
for arch in arm64 x86_64; do
  sweep "$dir/stock-judge" "$arch" > "$tmp/ref"
  cmp "$tmp/ref" "$tmp/$arch.out"
  sweep "$tmp/stock-pgo" "$arch" > "$tmp/check"
  cmp "$tmp/ref" "$tmp/check"
  print "$arch training sweep matches stock-judge"
done
mv "$tmp/stock-pgo" "$dir/stock-pgo"
print "$dir/stock-pgo"
