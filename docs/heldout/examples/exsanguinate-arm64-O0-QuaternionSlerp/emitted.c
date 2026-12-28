float QuaternionSlerp(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8, float d1, float d2, float d3, float d4, float d5, float d6, float d7, float d8, uint64_t s1) {
    _Alignas(16) uint8_t frame[128];
    uint8_t *frame_end = frame + sizeof frame - 16;
    uint32_t v17;
    float v73;
    float v80;
    uint32_t v159;
    float v172;
    double v213;
    float v333;
    float v430;
    float v553;
    float v555;
    uint32_t v622;
    uint32_t v624;
    uint32_t v626;
    uint32_t v628;
    uint32_t v630;
    uint32_t v632;
    uint32_t v634;
    uint32_t v636;
    float v660;
    uint64_t v743;
    uint64_t v781;
    *(uint64_t *)(frame_end + 0) = s1;
    *(uint64_t *)(uint64_t)(frame_end - 16) = 0;
    *(uint64_t *)(uint64_t)(frame_end - 8) = 0;
    v17 = *(uint32_t *)(uint64_t)(frame_end + 0);
    *(uint32_t *)(uint64_t)(frame_end - 48) = f32_bits(d1);
    *(uint32_t *)(uint64_t)(frame_end - 44) = f32_bits(d2);
    *(uint32_t *)(uint64_t)(frame_end - 40) = f32_bits(d3);
    *(uint32_t *)(uint64_t)(frame_end - 36) = f32_bits(d4);
    *(uint32_t *)(uint64_t)(frame_end - 64) = f32_bits(d5);
    *(uint32_t *)(uint64_t)(frame_end - 60) = f32_bits(d6);
    *(uint32_t *)(uint64_t)(frame_end - 56) = f32_bits(d7);
    *(uint32_t *)(uint64_t)(frame_end - 52) = f32_bits(d8);
    *(uint32_t *)(uint64_t)(frame_end - 68) = v17;
    *(uint64_t *)(uint64_t)(frame_end - 32) = 0;
    *(uint64_t *)(uint64_t)(frame_end - 24) = 0;
    v73 = *(float *)(uint64_t)(frame_end - 60);
    v80 = fmaf(*(float *)(uint64_t)(frame_end - 40), *(float *)(uint64_t)(frame_end - 56), fmaf(*(float *)(uint64_t)(frame_end - 48), *(float *)(uint64_t)(frame_end - 64), *(float *)(uint64_t)(frame_end - 44) * v73));
    *(float *)(uint64_t)(frame_end - 72) = fmaf(*(float *)(uint64_t)(frame_end - 36), *(float *)(uint64_t)(frame_end - 52), v80);
    if (*(float *)(uint64_t)(frame_end - 72) < 0.0f) {
        *(uint32_t *)(uint64_t)(frame_end - 64) = *(uint32_t *)(uint64_t)(frame_end - 64) ^ 0x80000000u;
        *(uint32_t *)(uint64_t)(frame_end - 60) = *(uint32_t *)(uint64_t)(frame_end - 60) ^ 0x80000000u;
        *(uint32_t *)(uint64_t)(frame_end - 56) = *(uint32_t *)(uint64_t)(frame_end - 56) ^ 0x80000000u;
        *(uint32_t *)(uint64_t)(frame_end - 52) = *(uint32_t *)(uint64_t)(frame_end - 52) ^ 0x80000000u;
        *(uint32_t *)(uint64_t)(frame_end - 72) = *(uint32_t *)(uint64_t)(frame_end - 72) ^ 0x80000000u;
    }
    v159 = *(uint32_t *)(uint64_t)(frame_end - 72) & 0x7fffffffu;
    if ((uint8_t)((uint8_t)(bits_f32(v159) < 1.0f) ^ (uint8_t)!__builtin_isunordered(bits_f32(v159), 1.0f))) {
        v781 = *(uint64_t *)(uint64_t)(frame_end - 40);
        *(uint64_t *)(uint64_t)(frame_end - 32) = *(uint64_t *)(uint64_t)(frame_end - 48);
        *(uint64_t *)(uint64_t)(frame_end - 24) = v781;
    } else {
        v172 = *(float *)(uint64_t)(frame_end - 72);
        if ((uint8_t)((uint8_t)(v172 < bits_f32(0x3f733333)) ^ (uint8_t)!__builtin_isunordered(v172, bits_f32(0x3f733333))) && v172 != bits_f32(0x3f733333)) {
            v622 = *(uint32_t *)(uint64_t)(frame_end - 48);
            v624 = *(uint32_t *)(uint64_t)(frame_end - 44);
            v626 = *(uint32_t *)(uint64_t)(frame_end - 40);
            v628 = *(uint32_t *)(uint64_t)(frame_end - 36);
            v630 = *(uint32_t *)(uint64_t)(frame_end - 64);
            v632 = *(uint32_t *)(uint64_t)(frame_end - 60);
            v634 = *(uint32_t *)(uint64_t)(frame_end - 56);
            v636 = *(uint32_t *)(uint64_t)(frame_end - 52);
            *(uint32_t *)(uint64_t)(frame_end - 112) = *(uint32_t *)(uint64_t)(frame_end - 68);
            v660 = QuaternionNlerp(a1, a2, a3, a4, a5, a6, a7, a8, bits_f32(v622), bits_f32(v624), bits_f32(v626), bits_f32(v628), bits_f32(v630), bits_f32(v632), bits_f32(v634), bits_f32(v636), *(uint64_t *)(frame_end - 112));
            *(uint32_t *)(uint64_t)(frame_end - 88) = f32_bits(v660);
            *(uint32_t *)(uint64_t)(frame_end - 84) = 0;
            *(uint32_t *)(uint64_t)(frame_end - 80) = 0;
            *(uint32_t *)(uint64_t)(frame_end - 76) = 0;
            v743 = *(uint64_t *)(uint64_t)(frame_end - 80);
            *(uint64_t *)(uint64_t)(frame_end - 32) = *(uint64_t *)(uint64_t)(frame_end - 88);
            *(uint64_t *)(uint64_t)(frame_end - 24) = v743;
        } else {
            v213 = acosf(a1, a2, a3, a4, a5, a6, a7, a8, bits_f64((uint64_t)*(uint32_t *)(uint64_t)(frame_end - 72)), bits_f64(0x3f733333), bits_f64((uint64_t)f32_bits(v80)), bits_f64((uint64_t)f32_bits(v73)), bits_f64((uint64_t)f32_bits(d5)));
            *(uint32_t *)(uint64_t)(frame_end - 92) = (uint32_t)f64_bits(v213);
            *(float *)(uint64_t)(frame_end - 96) = sqrtf(fmaf(bits_f32(*(uint32_t *)(uint64_t)(frame_end - 72) ^ 0x80000000u), *(float *)(uint64_t)(frame_end - 72), 1.0f));
            if (bits_f32(*(uint32_t *)(uint64_t)(frame_end - 96) & 0x7fffffffu) < bits_f32(0x358637bd)) {
                v553 = *(float *)(uint64_t)(frame_end - 48);
                v555 = *(float *)(uint64_t)(frame_end - 64);
                *(uint32_t *)(uint64_t)(frame_end - 108) = 0x3f000000u;
                *(float *)(uint64_t)(frame_end - 32) = fmaf(v553, bits_f32(0x3f000000), v555 * bits_f32(0x3f000000));
                *(float *)(uint64_t)(frame_end - 28) = fmaf(*(float *)(uint64_t)(frame_end - 44), bits_f32(0x3f000000), *(float *)(uint64_t)(frame_end - 60) * bits_f32(0x3f000000));
                *(float *)(uint64_t)(frame_end - 24) = fmaf(*(float *)(uint64_t)(frame_end - 40), bits_f32(0x3f000000), *(float *)(uint64_t)(frame_end - 56) * bits_f32(0x3f000000));
                *(float *)(uint64_t)(frame_end - 20) = fmaf(*(float *)(uint64_t)(frame_end - 36), bits_f32(0x3f000000), *(float *)(uint64_t)(frame_end - 52) * bits_f32(0x3f000000));
            } else {
                v333 = sinf((1.0f - *(float *)(uint64_t)(frame_end - 68)) * *(float *)(uint64_t)(frame_end - 92));
                *(float *)(uint64_t)(frame_end - 100) = v333 / *(float *)(uint64_t)(frame_end - 96);
                v430 = sinf(*(float *)(uint64_t)(frame_end - 68) * *(float *)(uint64_t)(frame_end - 92));
                *(float *)(uint64_t)(frame_end - 104) = v430 / *(float *)(uint64_t)(frame_end - 96);
                *(float *)(uint64_t)(frame_end - 32) = fmaf(*(float *)(uint64_t)(frame_end - 48), *(float *)(uint64_t)(frame_end - 100), *(float *)(uint64_t)(frame_end - 64) * *(float *)(uint64_t)(frame_end - 104));
                *(float *)(uint64_t)(frame_end - 28) = fmaf(*(float *)(uint64_t)(frame_end - 44), *(float *)(uint64_t)(frame_end - 100), *(float *)(uint64_t)(frame_end - 60) * *(float *)(uint64_t)(frame_end - 104));
                *(float *)(uint64_t)(frame_end - 24) = fmaf(*(float *)(uint64_t)(frame_end - 40), *(float *)(uint64_t)(frame_end - 100), *(float *)(uint64_t)(frame_end - 56) * *(float *)(uint64_t)(frame_end - 104));
                *(float *)(uint64_t)(frame_end - 20) = fmaf(*(float *)(uint64_t)(frame_end - 36), *(float *)(uint64_t)(frame_end - 100), *(float *)(uint64_t)(frame_end - 52) * *(float *)(uint64_t)(frame_end - 104));
            }
        }
    }
    return bits_f32(*(uint32_t *)(uint64_t)(frame_end - 32));
}
