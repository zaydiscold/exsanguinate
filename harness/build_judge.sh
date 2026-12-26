#!/bin/zsh
# build_judge.sh OUT: compiles only the SLEIGH half of Ghidra's engine, with judge_patch.py applied, into OUT/slajudge.
C=/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/cpp; here=${0:A:h}
mkdir -p $1/o; cp $C/*.hh $C/*.h $1/ 2>/dev/null; python3 -I $here/judge_patch.py $C $1 || exit 1
f=(address compression context float globalcontext loadimage marshal opcodes pcoderaw semantics slaformat sleigh sleighbase slghpatexpress slghpattern slghsymbol space translate xml multiprecision filemanage)
for x in $f; do [[ -e $1/$x.cc ]] || cp $C/$x.cc $1/; done; cp $here/slajudge.cc $1/
print -l $f slajudge | xargs -P 3 -I{} nice clang++ -std=c++11 -arch arm64 -O2 -w -I$1 -D__TERMINAL__ -c $1/{}.cc -o $1/o/{}.o || exit 1
clang++ -arch arm64 $1/o/*.o -lz -o $1/slajudge
