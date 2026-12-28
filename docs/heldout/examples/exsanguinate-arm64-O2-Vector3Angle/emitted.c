#include "shim.h"
#define Vector3Angle heldout_candidate_Vector3Angle

double heldout_candidate_Vector3Angle(float d1, float d2, float d3, float d4, float d5, float d6) {
    float v8;
    float v13;
    float v16;
    float v17;
    float v20;
    v8 = fmaf(d2, d6, bits_f32(f32_bits(d5 * d3) ^ 0x80000000u));
    v13 = fmaf(d3, d4, bits_f32(f32_bits(d6 * d1) ^ 0x80000000u));
    v16 = fmaf(d1, d5, bits_f32(f32_bits(d4 * d2) ^ 0x80000000u));
    v17 = v13 * v13;
    v20 = sqrtf(fmaf(v16, v16, fmaf(v8, v8, v17)));
    return atan2f(bits_f64((uint64_t)f32_bits(v20)), bits_f64((uint64_t)f32_bits(fmaf(d3, d6, fmaf(d1, d4, d2 * d5)))), bits_f64((uint64_t)f32_bits(d3)), bits_f64((uint64_t)f32_bits(d4)), bits_f64((uint64_t)f32_bits(d5)), bits_f64((uint64_t)f32_bits(d6)), bits_f64((uint64_t)f32_bits(v20)), bits_f64((uint64_t)f32_bits(v17)));
}
