#!/bin/bash
# usage: ghidra_refs.sh WORKDIR FILE...   full Ghidra analysis of each file, then its references
W=$1; shift; H=$(cd "$(dirname "$0")" && pwd)
for f in "$@"; do n=$(basename $f); mkdir -p $W/gh/r_$n
( /Applications/ghidra_12.0.3/support/analyzeHeadless $W/gh/r_$n P_$n -import $f -scriptPath $H/ghidra -postScript ListRefs.java $W/fz/gr_$n.txt -deleteProject > $W/fz/grl_$n.txt 2>&1; echo $n $(wc -l < $W/fz/gr_$n.txt) references ) & done; wait
