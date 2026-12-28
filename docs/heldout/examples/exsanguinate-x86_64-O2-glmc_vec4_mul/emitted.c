void glmc_vec4_mul(uint64_t a1, uint64_t a2, uint64_t a3) {
    uint64_t v8;
    uint64_t v9;
    v8 = *(uint64_t *)a1;
    v9 = *(uint64_t *)(a1 + 8);
    *(uint64_t *)a3 = 0;
    *(uint64_t *)(a3 + 8) = 0;
    return;
}
