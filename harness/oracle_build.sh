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
# Ghidra's installer leaves out the Toy processor that one fixture (skipnext2.xml) needs. Fetch it from the source
# tag of the same version and compile it into a private Ghidra tree of links, next to the judge.
ghidra=${src%/Ghidra/Features/*}
home=$out/home
toy=$home/Ghidra/Processors/Toy/data/languages
if [[ ! -s $toy/toy_builder_be_align2.sla ]]; then
  version=$(sed -n 's/^application.version=//p' "$ghidra/Ghidra/application.properties")
  mkdir -p "$toy"
  for p in "$ghidra"/Ghidra/Processors/*(/); do [[ ${p:t} == Toy ]] || ln -sfn "$p" "$home/Ghidra/Processors/${p:t}"; done
  ln -sfn "$ghidra/Ghidra/Features" "$home/Ghidra/Features"
  url=https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_${version}_build/Ghidra/Processors/Toy/data/languages
  for f in toy.{cspec,ldefs,pspec,sinc} toy64.cspec toy64-long8.cspec toyPosStack.cspec toyInstructions.sinc toy_builder.sinc toy_builder_be_align2.slaspec; do
    curl -fsS --max-time 20 "$url/$f" -o "$toy/$f"
  done
  "$ghidra/support/sleigh" "$toy/toy_builder_be_align2.slaspec" > "$out/toy.log" 2>&1 || { cat "$out/toy.log"; exit 1; }
fi
print "$home"
