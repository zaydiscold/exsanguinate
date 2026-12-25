#!/bin/sh
# xlift.sh SEEDS COUNT [RAW]: Unicorn against the x86-64 lifter, one process per seed.
for s in $1; do (uv run -q --with unicorn python harness/x86_exec.py fz/y$s.bin $s $2 $3 ${3:+./bw} 2>/dev/null; ./bw lift-check fz/y$s.bin > fz/y$s.txt; rm fz/y$s.bin) & done; wait
for s in $1; do tail -1 fz/y$s.txt; done | awk '{c+=$2;w+=$4;u+=$6;k+=$8;n+=$10} END {print "checked",c,"wrong",w,"unknown",u,"skipped",k,"nan",n}'
for s in $1; do grep '|' fz/y$s.txt; done | awk '{print $2}' | sort | uniq -c | sort -rn | head -40
