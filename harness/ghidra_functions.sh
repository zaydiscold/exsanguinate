#!/bin/bash
# usage: ghidra_functions.sh WORKDIR FILE...   full Ghidra analysis of each file, then its function list and cost
W=$1; shift; H=$(cd "$(dirname "$0")" && pwd)
for f in "$@"; do n=$(basename $f)
/usr/bin/time -l /Applications/ghidra_12.0.3/support/analyzeHeadless $W/gh P_$n -import $f -scriptPath $H/ghidra -postScript ListFunctions.java $W/fz/gf_$n.txt -deleteProject > $W/fz/gl_$n.txt 2>&1
echo $n $(grep " real" $W/fz/gl_$n.txt) $(grep "maximum res" $W/fz/gl_$n.txt) $(wc -l < $W/fz/gf_$n.txt) functions; done
