#!/bin/zsh
# oracle_build.sh [GHIDRA_CPP_DIR] [OUT]: build Ghidra's own decompiler console with action tracing, as the judge for the port.
set -eu
here=${0:A:h}
src=${1:-/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/cpp}
out=${2:-${here:h}/build/oracle}
mkdir -p "$out/obj"
skip='^(bfd_arch|loadimage_bfd|sleighexample|test|slgh_compile|slghparse|slghscan|.*ghidra.*|codedata|analyzesigs)$'
names=($(for f in $src/*.cc; do b=${f:t:r}; print $b; done | grep -Ev "$skip"))
export src out
print -l $names | xargs -P 6 -I{} sh -c '[ "$out/obj/{}.o" -nt "$src/{}.cc" ] || nice clang++ -std=c++11 -O2 -w -arch arm64 -D__TERMINAL__ -DOPACTION_DEBUG -I"$src" -c "$src/{}.cc" -o "$out/obj/{}.o"'
clang++ -arch arm64 "$out"/obj/*.o -lz -o "$out/decomp"
print "$out/decomp"
