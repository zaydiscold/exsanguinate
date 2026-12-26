#!/bin/zsh
# ghidra_engine.sh OUT_DIR: builds Ghidra's own C++ decompiler tests for arm64 at -O2, without Java and without bfd.
R=/Applications/ghidra_12.0.3; mkdir -p $1/o; cp -R $R/Ghidra/Features/Decompiler/src/decompile/. $1/; cd $1/cpp || exit 1
C=(-std=c++11 -arch arm64 -O2 -w -I. -D__TERMINAL__)
{ ls *.cc | grep -v 'bfd\|analyzesigs\|codedata\|ghidra\|slgh_compile\|slghparse\|slghscan\|sleighexample\|consolemain'; ls ../unittests/*.cc; } |
  xargs -P 2 -I{} sh -c "nice clang++ $C -c {} -o ../o/\$(basename {}).o" || exit 1
clang++ -arch arm64 ../o/*.o -lz -o ../gtest && ../gtest -sleighpath $R -path ../datatests datatests | tail -8
