#!/bin/bash
# usage: ghidra_blocks.sh WORKDIR FILE...   full Ghidra analysis of each file, then its basic blocks
W=$1; shift; H=$(cd "$(dirname "$0")" && pwd)
for f in "$@"; do n=$(basename $f); mkdir -p $W/gh/b_$n
( /Applications/ghidra_12.0.3/support/analyzeHeadless $W/gh/b_$n P_$n -import $f -scriptPath $H/ghidra -postScript ListBlocks.java $W/fz/gb_$n.txt -deleteProject > $W/fz/gbl_$n.txt 2>&1; echo $n $(grep -c '^F' $W/fz/gb_$n.txt) functions ) & done; wait
