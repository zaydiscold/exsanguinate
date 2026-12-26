"""Compile the emitted C with distinct synthetic FS and GS inputs on each thread."""
from pathlib import Path
import subprocess
import sys
import tempfile


def check(sang, root):
    asm = root / 'segments.s'
    asm.write_text("""
.text
.globl _read_fs
_read_fs:
  movq %fs:24, %rax
  ret
.globl _read_gs
_read_gs:
  movq %gs:16, %rax
  ret
.globl _both
_both:
  movq %fs:8, %rax
  addq %gs:8, %rax
  ret
.globl _store_gs
_store_gs:
  movq %rdi, %gs:24
  ret
""")
    obj = root / 'segments.dylib'
    subprocess.run(['clang', '-arch', 'x86_64', '-dynamiclib', asm, '-o', obj], check=True)
    c = subprocess.check_output([sang, 'decomp', obj], text=True, timeout=30)
    test = root / 'main.c'
    test.write_text('#include "decomp_rt.h"\n#include <pthread.h>\n' + c + """
_Thread_local uint64_t sang_fs_base, sang_gs_base;
static void *check(void *arg) {
    uint64_t seed = (uintptr_t)arg;
    uint64_t f[4] = {0}, g[4] = {0};
    sang_fs_base = (uintptr_t)f;
    sang_gs_base = (uintptr_t)g;
    for (int i=0; i<4096; i++) {
        seed = 6364136223846793005ULL * seed + 1;
        f[3] = seed;
        g[2] = ~seed;
        f[1] = seed * 9;
        g[1] = seed * 4;
        store_gs(seed ^ 123);
        if (read_fs() != seed || read_gs() != ~seed ||
            both() != seed * 13 || g[3] != (seed ^ 123)) return arg;
    }
    return 0;
}
int main(void) {
    pthread_t threads[2];
    for (uintptr_t i=0; i<2; ++i)
        if (pthread_create(&threads[i], 0, check, (void *)(i+1))) return 1;
    for (int i=0; i<2; ++i) {
        void *result;
        if (pthread_join(threads[i], &result) || result) return 1;
    }
    return 0;
}
""")
    exe = root / 'test'
    try:
        subprocess.run(['clang', '-I', Path(__file__).resolve().parent, '-std=c11', '-O2',
                        '-pthread', test, '-o', exe], check=True, timeout=30)
        subprocess.run([exe], check=True, timeout=30)
    except subprocess.CalledProcessError:
        print(c)
        raise
    print('32768 synthetic segment load, sum and store checks passed on two threads')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        check(sys.argv[1], Path(directory))
