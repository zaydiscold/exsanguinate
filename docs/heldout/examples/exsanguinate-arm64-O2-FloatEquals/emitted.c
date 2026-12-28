uint64_t FloatEquals(double d1, double d2, double d3) {
    return (uint64_t)(0.0f <= fmax(fmax(bits_f32((uint32_t)f64_bits(d1) & 0x7fffffffu), bits_f32((uint32_t)f64_bits(d2) & 0x7fffffffu)), 1.0f) * bits_f32(0x358637bd));
}
