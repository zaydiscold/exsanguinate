#include "shim.h"
#include <cglm/types.h>
typedef struct Vector2 {
    float x;
    float y;
} Vector2;
typedef struct Vector3 {
    float x;
    float y;
    float z;
} Vector3;
typedef struct Vector4 {
    float x;
    float y;
    float z;
    float w;
} Vector4;
typedef struct Matrix {
    float m0, m4, m8, m12;      // Matrix first row (4 components)
    float m1, m5, m9, m13;      // Matrix second row (4 components)
    float m2, m6, m10, m14;     // Matrix third row (4 components)
    float m3, m7, m11, m15;     // Matrix fourth row (4 components)
} Matrix;
typedef struct float3 {
    float v[3];
} float3;
typedef struct float16 {
    float v[16];
} float16;
typedef Vector4 Quaternion;
extern uLong adler32_z(uLong, const unsigned char *, size_t);
#define adler32 heldout_candidate_adler32
extern uLong heldout_decl_0(uLong, const unsigned char *, size_t);
#define adler32_z ((__typeof__(&heldout_decl_0))(image + 0x7400))
uint64_t heldout_candidate_adler32(uint64_t a1, uint64_t a2, uint32_t a3) {
    return adler32_z(a1, a2, (uint64_t)a3);
}
