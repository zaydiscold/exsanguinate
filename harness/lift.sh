#!/bin/sh
# lift.sh SEEDS COUNT [WORDS]: real executions against the lifter, one file per seed, four at a time.
for s in $1; do (./a64_exec fz/l$s.bin $s $2 $3 2>/dev/null; ./bw lift-check fz/l$s.bin > fz/l$s.txt; rm fz/l$s.bin) & done; wait
for s in $1; do tail -1 fz/l$s.txt; done | awk '{c+=$2;w+=$4;u+=$6;k+=$8;n+=$10} END {print "checked",c,"wrong",w,"unknown",u,"skipped",k,"nan",n}'
for s in $1; do grep '|' fz/l$s.txt; done | awk '{print $2}' | sort | uniq -c | sort -rn | head -30
