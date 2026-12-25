// Runs AArch64 instructions on this processor, one at a time from a known state, and records what changed.
// usage: a64_exec OUT SEED COUNT [WORDS.bin]   (words from a file, otherwise random ones by class)
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
typedef uint64_t u64; typedef uint32_t u32;
typedef struct { u64 x[32]; u64 v[64]; u64 nzcv; u64 taken; u64 ox[32]; u64 ov[64]; u64 onzcv; u64 realsp; } State;
// offsets: x 0, v 256, nzcv 768, taken 776, ox 784, ov 1040, onzcv 1552, realsp 1560
#define L(S,a,b) "ldp x" #a ", x" #b ", [x" #S ", #8*" #a "]\n"
#define T(S) \
 __asm__(".text\n.p2align 4\n.globl _t" #S "\n_t" #S ":\n" \
 "sub sp, sp, #192\nstp x19,x20,[sp]\nstp x21,x22,[sp,#16]\nstp x23,x24,[sp,#32]\nstp x25,x26,[sp,#48]\nstp x27,x28,[sp,#64]\nstp x29,x30,[sp,#80]\n" \
 "stp d8,d9,[sp,#96]\nstp d10,d11,[sp,#112]\nstp d12,d13,[sp,#128]\nstp d14,d15,[sp,#144]\n" \
 "mov x" #S ", x0\nmov x9, sp\nstr x9, [x" #S ", #1560]\nadd x9, x" #S ", #256\n" \
 "ld1 {v0.2d-v3.2d},[x9],#64\nld1 {v4.2d-v7.2d},[x9],#64\nld1 {v8.2d-v11.2d},[x9],#64\nld1 {v12.2d-v15.2d},[x9],#64\n" \
 "ld1 {v16.2d-v19.2d},[x9],#64\nld1 {v20.2d-v23.2d},[x9],#64\nld1 {v24.2d-v27.2d},[x9],#64\nld1 {v28.2d-v31.2d},[x9],#64\n" \
 "ldr x9,[x" #S ",#768]\nmsr nzcv, x9\nldr x9,[x" #S ",#248]\nmov sp, x9\n" \
 ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28,29,30\n.if \\n - " #S "\nldr x\\n,[x" #S ",#8*\\n]\n.endif\n.endr\n" \
 ".globl _p" #S "\n_p" #S ":\nnop\nb 1f\nb 2f\n" \
 "1: str x0,[x" #S ",#784]\nmov x0,#0\nb 3f\n2: str x0,[x" #S ",#784]\nmov x0,#1\n3: str x0,[x" #S ",#776]\n" \
 ".irp n,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28,29,30\nstr x\\n,[x" #S ",#784+8*\\n]\n.endr\n" \
 "mrs x9, nzcv\nstr x9,[x" #S ",#1552]\nmov x9, sp\nstr x9,[x" #S ",#1032]\nldr x9,[x" #S ",#1560]\nmov sp, x9\nadd x9, x" #S ", #1040\n" \
 "st1 {v0.2d-v3.2d},[x9],#64\nst1 {v4.2d-v7.2d},[x9],#64\nst1 {v8.2d-v11.2d},[x9],#64\nst1 {v12.2d-v15.2d},[x9],#64\n" \
 "st1 {v16.2d-v19.2d},[x9],#64\nst1 {v20.2d-v23.2d},[x9],#64\nst1 {v24.2d-v27.2d},[x9],#64\nst1 {v28.2d-v31.2d},[x9],#64\n" \
 "ldp x19,x20,[sp]\nldp x21,x22,[sp,#16]\nldp x23,x24,[sp,#32]\nldp x25,x26,[sp,#48]\nldp x27,x28,[sp,#64]\nldp x29,x30,[sp,#80]\n" \
 "ldp d8,d9,[sp,#96]\nldp d10,d11,[sp,#112]\nldp d12,d13,[sp,#128]\nldp d14,d15,[sp,#144]\nadd sp, sp, #192\nret\n.globl _e" #S "\n_e" #S ":\n"); \
 extern char t##S[], p##S[], e##S[];
T(19) T(20) T(21) T(22) T(23) T(24) T(25) T(26) T(27) T(28)
static char *Ts[] = {t19,t20,t21,t22,t23,t24,t25,t26,t27,t28}, *Ps[] = {p19,p20,p21,p22,p23,p24,p25,p26,p27,p28}, *Es[] = {e19,e20,e21,e22,e23,e24,e25,e26,e27,e28};
static u64 seed;
static u64 rnd(void) { u64 z = (seed += 0x9E3779B97F4A7C15ull); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static u64 pattern(u64 i) { u64 z = (i + 1) * 0x9E3779B97F4A7C15ull; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static sigjmp_buf jb;
static void onsig(int s) { siglongjmp(jb, s); }
#define SIZE 65536
static u64 value(void) {
  u64 r = rnd();
  switch (r & 7) { case 0: return (r >> 8) & 255; case 1: return -(int64_t)((r >> 8) & 255); case 2: return 1ull << ((r >> 8) & 63); case 3: return (1ull << ((r >> 8) & 63)) - 1;
    case 4: return (r >> 8) & 0xffffffff; case 5: { static const u64 e[] = {0, ~0ull, 1, 1ull << 63, (1ull << 63) - 1, 0x80000000, 0x7fffffff, 0xffffffff}; return e[(r >> 8) & 7]; } default: return rnd(); }
}
static u64 fvalue(int dbl) {
  u64 r = rnd(); u64 one;
  if (dbl) { double d; switch (r & 7) { case 0: d = (double)(int64_t)((r >> 8) & 1023) - 512; break; case 1: d = ((double)(int64_t)rnd()) / 4294967296.0; break; case 2: d = ((int)((r >> 8) & 255) - 128) + 0.5; break;
      case 3: { static const u64 e[] = {0, 1ull<<63, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 1, 0x7fefffffffffffff, 0x43e0000000000000}; return e[(r >> 8) & 7]; }
      case 4: d = (double)(int64_t)rnd(); break; case 5: d = (double)(int32_t)rnd() + 0.5; break; case 6: d = ((double)(int64_t)rnd()) / 9223372036854775808.0; break; default: return rnd(); }
    memcpy(&one, &d, 8); return one; }
  float f; u32 o; switch (r & 7) { case 0: f = (float)((int)((r >> 8) & 1023) - 512); break; case 1: f = (float)(int32_t)rnd() / 65536.0f; break; case 2: f = ((int)((r >> 8) & 255) - 128) + 0.5f; break;
      case 3: { static const u32 e[] = {0, 1u<<31, 0x7f800000, 0xff800000, 0x7fc00000, 1, 0x7f7fffff, 0x4f000000}; return e[(r >> 8) & 7]; }
      case 4: f = (float)(int64_t)rnd(); break; case 5: f = (float)(int32_t)rnd(); break; case 6: f = (float)(int32_t)rnd() / 2147483648.0f; break; default: return rnd() & 0xffffffff; }
  memcpy(&o, &f, 4); return o;
}
static u32 make(void) { // a random word of one of the classes the lifter handles
  u32 w = (u32)rnd();
  switch (rnd() % 14) {
    case 0: case 1: return (w & 0xE3FFFFFF) | 0x10000000;            // data processing, immediate
    case 2: case 3: return (w & 0xF1FFFFFF) | 0x0A000000;            // register: logical, add
    case 4: return (w & 0xE0000FFF & ~0x20000000) | 0x1AC00000 | (rnd() & 0x1F0000) | ((rnd() % 12) << 10); // two source
    case 5: return (w & 0x800003FF) | 0x5AC00000 | ((rnd() % 6) << 10); // one source
    case 6: return (w & 0x80E0FFFF & 0x80E07FFF) | 0x1B000000 | (rnd() & 0x1F8000); // three source
    case 7: return (w & 0xE0E0FFFF) | 0x1A000000 | (rnd() & 0x1F0000);  // carry, select, compare
    case 8: return (w & 0x80FFFFFF) | 0x1E000000;                     // scalar float
    case 9: return (w & 0x007FFFFF) | 0x1F000000 | ((rnd() & 1) << 22);  // fused multiply
    case 10: return (w & 0xC5FFFFFF) | 0x38000000 ;                     // load, store
    case 11: return (w & 0xC5FFFFFF & ~0x00200000) | 0x28000000;       // pairs
    case 12: { u32 k = rnd() % 3; if (k == 0) return 0x54000000 | (w & 15); if (k == 1) return 0x34000000 | (w & 0x8100001F); return 0x36000000 | (w & 0x81F8001F); }
    default: return (w & 0x9FFFFFFF & 0xC03FFFFF) | 0x38200000 | (w & 0xC0000000); // atomics and register offset
  }
}
int main(int c, char **a) {
  FILE *o = fopen(a[1], "wb"); seed = strtoull(a[2], 0, 0); u64 want = strtoull(a[3], 0, 0), done = 0, faults = 0;
  u32 *words = 0; u64 nw = 0;
  if (c > 4) { FILE *f = fopen(a[4], "rb"); fseek(f, 0, 2); nw = ftell(f) / 4; rewind(f); words = malloc(nw * 4); fread(words, 4, nw, f); fclose(f); }
  char *raw = mmap(0, SIZE + 65536, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); char *mem = raw; u64 *cells = (u64 *)mem;
  char *jit = mmap(0, 65536, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
  if (jit == MAP_FAILED) { perror("mmap"); return 1; }
  stack_t ss = {malloc(131072), 131072, 0}; sigaltstack(&ss, 0);
  struct sigaction sa = {0}; sa.sa_handler = onsig; sa.sa_flags = SA_ONSTACK | SA_NODEFER; int sg[] = {SIGILL, SIGSEGV, SIGBUS, SIGTRAP, SIGFPE, SIGSYS}; for (int i = 0; i < 6; i++) sigaction(sg[i], &sa, 0);
  pthread_jit_write_protect_np(0); for (int i = 0; i < 10; i++) memcpy(jit + i * 4096, Ts[i], Es[i] - Ts[i]); pthread_jit_write_protect_np(1); sys_icache_invalidate(jit, 65536);
  for (u64 i = 0; i < SIZE / 8; i++) cells[i] = pattern(i);
  u64 head[3] = {(u64)mem, SIZE, 0}; fwrite(head, 8, 3, o);
  static State s, before;
  u64 tries = 0;
  while (done < want && tries++ < want * 40) {
    u32 w = words ? words[rnd() % nw] : make();
    u32 cls = (w >> 25) & 15; int branch = 0;
    if (cls == 10 || cls == 11) {
      if ((w & 0xFF000010) == 0x54000000) { w = (w & 0xFF00001F) | (2 << 5); branch = 1; }
      else if ((w & 0x7E000000) == 0x34000000) { w = (w & 0xFF00001F) | (2 << 5); branch = 1; }
      else if ((w & 0x7E000000) == 0x36000000) { w = (w & 0xFFF8001F) | (2 << 5); branch = 1; }
      else continue; }
    if (cls < 4 || (cls == 5 && 0)) continue;
    u32 f[4] = {w & 31, (w >> 5) & 31, (w >> 10) & 31, (w >> 16) & 31}; int ls = (cls & 5) == 4, bad = 0;
    for (int i = 0; i < 4; i++) if (f[i] == 18 || f[i] == 17) bad = 1;
    if (bad) continue;
    if ((w & 0x3F000000) == 0x08000000) if (!((w >> 21) & 1) && !((w >> 23) & 1)) continue; // exclusives depend on the monitor
    if ((w & 0x3FA00000) == 0x08200000 && (w >> 31)) continue;
    if ((w & 0xFFFE0000) == 0xDAC10000 || (w & 0xFF200400) == 0xF8200400) continue; // pointer authentication
    // Writeback to a register that is also transferred is unpredictable.
    if (ls && !((w >> 26) & 1)) {
      int pair = ((w >> 28) & 3) == 2, wb = pair ? ((w >> 23) & 1) : (((w >> 24) & 1) == 0 && ((w >> 10) & 1) && ((w>>28)&3)==3);
      if (wb && f[1] != 31 && (f[0] == f[1] || (pair && f[2] == f[1]))) continue;
      if (pair && ((w >> 22) & 1) && f[0] == f[2]) continue;
    }
    if (ls && ((w >> 26) & 1) && ((w >> 28) & 3) == 2 && ((w >> 22) & 1) && f[0] == f[2]) continue;
    int t = -1; for (int k = rnd() % 10, n = 0; n < 10; n++, k = (k + 1) % 10) { int r = 19 + k, hit = 0; for (int i = 0; i < 4; i++) if (f[i] == r || f[i] + 1 == r) hit = 1; if (!hit) { t = k; break; } }
    if (t < 0) continue;
    for (int i = 0; i < 31; i++) s.x[i] = value();
    if (rnd() & 1) { s.x[f[1] % 31] = s.x[f[3] % 31]; } // equal operands now and then
    for (int i = 0; i < 32; i++) { s.v[2 * i] = fvalue((w >> 22) & 1); s.v[2 * i + 1] = value(); }
    if ((rnd() & 7) == 0) s.v[2 * f[1]] = s.v[2 * f[3]];
    s.x[31] = (u64)mem + SIZE / 2 + 16 * (rnd() & 63); s.x[18] = 0;
    s.nzcv = (rnd() & 15) << 28;
    if (ls) {
      u64 b = (u64)mem + SIZE / 2 + 16 * (rnd() & 31); if (((w >> 28) & 3) == 3 && !((w >> 21) & 1)) b += rnd() & 15;
      if (f[1] != 31) s.x[f[1]] = b;
      int regoff = ((w >> 28) & 3) == 3 && !((w >> 24) & 1) && ((w >> 21) & 1) && ((w >> 10) & 3) == 2;
      if (regoff && f[3] != 31 && f[3] != f[1]) { int64_t v = (int64_t)(rnd() & 1023) - ((w >> 13 & 4) ? 512 : 0); if (((w >> 13) & 3) == 2) v = (v & 0xffffffff) | (rnd() << 32); s.x[f[3]] = v; }
      if (((w >> 28) & 3) == 0 && ((w >> 21) & 1) && (rnd() & 1)) { u64 v = *(u64 *)s.x[f[1]]; if (f[1] != 31 && f[3] != f[1]) s.x[f[3] % 31] = v; if (((w>>23)&1)==0 && f[3] < 30 && f[3] + 1 != f[1]) s.x[f[3] + 1] = ((u64 *)s.x[f[1]])[1]; }
    }
    s.x[19 + t] = (u64)&s;
    char *slot = jit + t * 4096 + (Ps[t] - Ts[t]);
    pthread_jit_write_protect_np(0); *(u32 *)slot = w; pthread_jit_write_protect_np(1); sys_icache_invalidate(slot, 4);
    before = s;
    int sig = sigsetjmp(jb, 1);
    if (sig == 0) ((void (*)(State *))(jit + t * 4096))(&s);
    u64 rec[137] = {0}; int nm = 0, over = 0;
    for (u64 i = 0; i < SIZE / 8; i++) if (cells[i] != pattern(i)) { if (nm < 8) { rec[117 + 2 * nm] = (u64)&cells[i]; rec[118 + 2 * nm] = cells[i]; nm++; } else over = 1; cells[i] = pattern(i); }
    if (sig) { faults++; continue; }
    if (over || memcmp(&before, &s, 776)) continue;
    rec[0] = w; rec[135] = (u64)slot + (branch && s.taken ? 8 : 4); rec[1] = (u64)slot; memcpy(rec + 2, before.x, 256); memcpy(rec + 34, before.v, 512); for (int i = 0; i < 4; i++) rec[98] |= ((before.nzcv >> (31 - i)) & 1) << i;
    int nr = 0;
    for (int i = 0; i < 32; i++) if (i != 18 && s.ox[i] != before.x[i]) { if (nr < 8) { rec[100 + 2 * nr] = i; rec[101 + 2 * nr] = s.ox[i]; } nr++; }
    for (int i = 0; i < 64; i++) if (s.ov[i] != before.v[i]) { if (nr < 8) { rec[100 + 2 * nr] = 32 + i; rec[101 + 2 * nr] = s.ov[i]; } nr++; }
    for (int i = 0; i < 4; i++) { u64 n = (s.onzcv >> (31 - i)) & 1; if (n != ((before.nzcv >> (31 - i)) & 1)) { if (nr < 8) { rec[100 + 2 * nr] = 96 + i; rec[101 + 2 * nr] = n; } nr++; } }
    if (nr > 8) continue;
    rec[99] = nr; rec[116] = nm; fwrite(rec, 8, 137, o); done++;
  }
  fclose(o); fprintf(stderr, "recorded %llu, faulted %llu\n", done, faults); return 0;
}
