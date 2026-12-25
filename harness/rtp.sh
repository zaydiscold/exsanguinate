# rtp.sh TRIALS NAME...: rt.sh with three builds at a time
T=$1; shift; for s in $@; do for a in arm64 x86_64; do for o in 0 1 2 s; do echo $s $a $o $T; done; done; done | xargs -P 4 -L1 sh -c 'uv run -q python harness/roundtrip.py ./bw dc/$0.c dc/$0_$1_$2.dylib $1 $3 $X > fz/$0_$1_$2.rt$X 2>&1'
for s in $@; do cat fz/${s}_*.rt$X; done
