// What the decompiled C leans on. `image` is where the original program is loaded.
#include <stdint.h>
#include <string.h>
extern unsigned char *image;
typedef struct { uint64_t a, b; } pair;
static inline float bits_f32(uint32_t x){float f;memcpy(&f,&x,4);return f;}
static inline double bits_f64(uint64_t x){double f;memcpy(&f,&x,8);return f;}
static inline uint32_t f32_bits(float x){uint32_t f;memcpy(&f,&x,4);return f;}
static inline uint64_t f64_bits(double x){uint64_t f;memcpy(&f,&x,8);return f;}
#define OV(b) static inline uint32_t carry##b(uint##b##_t a,uint##b##_t c){return (uint##b##_t)(a+c)<a;} \
 static inline uint32_t add_overflows##b(uint##b##_t a,uint##b##_t c){int##b##_t r;return __builtin_add_overflow((int##b##_t)a,(int##b##_t)c,&r);} \
 static inline uint32_t sub_overflows##b(uint##b##_t a,uint##b##_t c){int##b##_t r;return __builtin_sub_overflow((int##b##_t)a,(int##b##_t)c,&r);}
OV(8) OV(16) OV(32) OV(64)
static inline uint32_t clz32(uint32_t x){return x?__builtin_clz(x):32;}
static inline uint64_t clz64(uint64_t x){return x?__builtin_clzll(x):64;}
static inline uint16_t clz16(uint16_t x){return x?__builtin_clz(x)-16:16;}
#define popcount8 __builtin_popcount
#define popcount16 __builtin_popcount
#define popcount32 __builtin_popcount
#define popcount64 __builtin_popcountll
#define reverse_bits32 __builtin_bitreverse32
#define reverse_bits64 __builtin_bitreverse64
#define swap_bytes16 __builtin_bswap16
#define swap_bytes32 __builtin_bswap32
#define swap_bytes64 __builtin_bswap64
static inline uint32_t div_wide_u32(uint32_t h,uint32_t l,uint32_t d){return (((uint64_t)h<<32)|l)/d;}
static inline uint32_t rem_wide_u32(uint32_t h,uint32_t l,uint32_t d){return (((uint64_t)h<<32)|l)%d;}
static inline uint32_t div_wide_s32(uint32_t h,uint32_t l,uint32_t d){return (int64_t)(((uint64_t)h<<32)|l)/(int32_t)d;}
static inline uint32_t rem_wide_s32(uint32_t h,uint32_t l,uint32_t d){return (int64_t)(((uint64_t)h<<32)|l)%(int32_t)d;}
static inline uint64_t div_wide_u64(uint64_t h,uint64_t l,uint64_t d){return (((unsigned __int128)h<<64)|l)/d;}
static inline uint64_t rem_wide_u64(uint64_t h,uint64_t l,uint64_t d){return (((unsigned __int128)h<<64)|l)%d;}
static inline uint64_t div_wide_s64(uint64_t h,uint64_t l,uint64_t d){return (__int128)(((unsigned __int128)h<<64)|l)/(int64_t)d;}
static inline uint64_t rem_wide_s64(uint64_t h,uint64_t l,uint64_t d){return (__int128)(((unsigned __int128)h<<64)|l)%(int64_t)d;}
#define sqrt __builtin_sqrt
#define sqrtf __builtin_sqrtf
#define fma __builtin_fma
#define fmaf __builtin_fmaf
#define rint __builtin_rint
#define floor __builtin_floor
#define ceil __builtin_ceil
#define trunc __builtin_trunc
#define round __builtin_round
