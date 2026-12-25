CL=/opt/homebrew/opt/llvm/bin/clang; SDK=$(xcrun --show-sdk-path)
for a in arm64 x86_64; do for o in 0 1 2 s; do $CL -isysroot $SDK -arch $a -O$o -fno-vectorize -fno-slp-vectorize -dynamiclib $1.c -o $1_${a}_$o.dylib 2>&1 | grep -E "error" | head -3; done; done
