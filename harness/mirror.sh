#!/bin/zsh
# Copy Bloodwork's sources from the checkout into the project home.
S=/private/tmp/claude-501/-Users-zaydk--t3-scratch-2026-12-23-okay-the-only-goal-right-862d918d/9f64fe14-0bee-40ac-a612-db053626529e/scratchpad
H=/Users/zaydk/Developer/blood-contributions/bloodwork
mkdir -p $H/source/apps $H/source/pkg/binfmt $H/harness
rsync -a $S/d-bw/apps/bw $H/source/apps/
cd $S/d-bw && for f in $(git status --short pkg | awk '{print $2}'); do mkdir -p $H/source/${f:h}; cp $f $H/source/$f; done
rsync -a $S/w-bw/harness/ $H/harness/ 2>/dev/null
cp $S/w-bw/mirror.sh $H/harness/mirror.sh
