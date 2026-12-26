#!/bin/zsh
# Link the same output adapter to unmodified Ghidra objects from ghidra_engine.sh.
set -eu
dir=${1:A}
here=${0:A:h}
files=(address compression context float globalcontext loadimage marshal opcodes pcoderaw semantics slaformat sleigh sleighbase slghpatexpress slghpattern slghsymbol space translate xml multiprecision filemanage)
objects=()
for file in $files; do objects+=("$dir/o/$file.cc.o"); done
nice clang++ -std=c++11 -arch arm64 -O2 -w -I"$dir/cpp" -D__TERMINAL__ "$here/slajudge.cc" "${objects[@]}" -lz -o "$dir/stock-judge"
