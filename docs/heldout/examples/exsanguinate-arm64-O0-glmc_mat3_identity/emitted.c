#include "shim.h"
#define glmc_mat3_identity heldout_candidate_glmc_mat3_identity
#define data_20010 ((uint64_t)(image + 0x20010))
float heldout_candidate_glmc_mat3_identity(uint64_t a1) {
    _Alignas(16) uint8_t frame[64];
    uint8_t *frame_end = frame + sizeof frame;
    uint32_t v214;
    *(uint64_t *)(uint64_t)(frame_end - 24) = *(uint64_t *)*(uint64_t *)data_20010;
    memset((uint64_t)(frame_end - 64), 0, 36);
    *(uint32_t *)(uint64_t)(frame_end - 64) = 0x3f800000u;
    *(uint32_t *)(uint64_t)(frame_end - 48) = 0x3f800000u;
    *(uint32_t *)(uint64_t)(frame_end - 32) = 0x3f800000u;
    *(uint32_t *)a1 = *(uint32_t *)(uint64_t)(frame_end - 64);
    *(uint32_t *)(a1 + 4) = *(uint32_t *)(uint64_t)(frame_end - 60);
    *(uint32_t *)(a1 + 8) = *(uint32_t *)(uint64_t)(frame_end - 56);
    *(uint32_t *)(a1 + 12) = *(uint32_t *)(uint64_t)(frame_end - 52);
    *(uint32_t *)(a1 + 16) = *(uint32_t *)(uint64_t)(frame_end - 48);
    *(uint32_t *)(a1 + 20) = *(uint32_t *)(uint64_t)(frame_end - 44);
    *(uint32_t *)(a1 + 24) = *(uint32_t *)(uint64_t)(frame_end - 40);
    *(uint32_t *)(a1 + 28) = *(uint32_t *)(uint64_t)(frame_end - 36);
    v214 = *(uint32_t *)(uint64_t)(frame_end - 32);
    *(uint32_t *)(a1 + 32) = v214;
    if (*(uint64_t *)*(uint64_t *)data_20010 != *(uint64_t *)(uint64_t)(frame_end - 24)) {
        __stack_chk_fail();
        __builtin_unreachable();
    }
    return bits_f32(v214);
}
