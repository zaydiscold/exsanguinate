for f in ls_arm ls_x64 bash_x64 bw_arm; do echo "$f $( { ./bw cfg corpus/thin/$f > fz/cfg.$f; } 2>&1 | tail -3)"; uv run -q python harness/blocks_diff.py fz/cfg.$f fz/gb_$f.txt ${1:-4}; done
uv run -q python harness/tables_diff.py . ls_arm ls_x64 bash_x64 bw_arm
