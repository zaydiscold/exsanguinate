#include "shim.h"
#define QuaternionFromMatrix heldout_candidate_QuaternionFromMatrix
#define data_92e0 ((uint64_t)(image + 0x92e0))
#define data_b084 ((uint64_t)(image + 0xb084))
#define data_b0a8 ((uint64_t)(image + 0xb0a8))
#define data_b1b0 ((uint64_t)(image + 0xb1b0))
void heldout_candidate_QuaternionFromMatrix(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t s1, uint64_t s2, uint64_t s3, uint64_t s4, uint64_t s5, uint64_t s6) {
    _Alignas(16) uint8_t frame[64];
    uint8_t *frame_end = frame + sizeof frame - 64;
    float v8;
    float v12;
    float v20;
    float v21;
    float v27;
    float v33;
    uint8_t v37;
    float v58;
    uint8_t v61;
    float v69;
    float v73;
    uint8_t v76;
    float v92;
    float v99;
    uint64_t v114;
    *(uint64_t *)(frame_end + 8) = s1;
    *(uint64_t *)(frame_end + 16) = s2;
    *(uint64_t *)(frame_end + 24) = s3;
    *(uint64_t *)(frame_end + 32) = s4;
    *(uint64_t *)(frame_end + 40) = s5;
    *(uint64_t *)(frame_end + 48) = s6;
    v8 = *(float *)(uint64_t)(frame_end + 8);
    v12 = *(float *)(uint64_t)(frame_end + 28);
    v20 = *(float *)(uint64_t)(frame_end + 48);
    v21 = v8 + v12 + v20;
    v27 = v8 - v12 - v20;
    v33 = v12 - v8 - v20;
    v37 = (uint8_t)__builtin_isunordered(v27, v21);
    v58 = v21 < v27 ? v27 : v21;
    v61 = (uint8_t)__builtin_isunordered(v33, v58);
    v69 = v20 - v8 - v12;
    v73 = v58 < v33 ? v33 : v58;
    v76 = (uint8_t)__builtin_isunordered(v69, v73);
    v92 = (v73 < v69 ? v69 : v73) + *(float *)data_b084;
    v99 = sqrtf(v92) * *(float *)data_b0a8;
    v114 = (int64_t)(int32_t)((uint32_t *)data_92e0)[(v69 < v73 || v76) || (v69 == v73 || v76) ? (v33 < v58 || v61) || (v33 == v58 || v61) ? !(v27 < v21) && !v37 && v27 != v21 && !v37 : 2 : 3] + data_92e0;
    ((uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, double, double, double, double, double, double))v114)(a1, a2, v114, data_92e0, a5, a6, bits_f64((uint64_t)f32_bits(v92)), bits_f64((uint64_t)f32_bits(v8)), bits_f64((uint64_t)f32_bits(v99)), bits_f64((uint64_t)f32_bits(*(float *)data_b1b0 / v99)), bits_f64((uint64_t)f32_bits(v58)), bits_f64((uint64_t)f32_bits(v73)));
    return;
}
