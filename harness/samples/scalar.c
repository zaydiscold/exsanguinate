// Unsigned arithmetic only. Every function has the same prototype.
typedef unsigned long U;
#define F __attribute__((noinline, visibility("default"))) U
F demo_affine(U a, U b) { return 7 * a + b; }
F demo_distance(U a, U b) { return a > b ? a - b : b - a; }
F demo_mask(U a, U b) { return (a & 255) | (b << 8); }
F demo_max(U a, U b) { return a > b ? a : b; }
F demo_mod(U a, U b) { return b ? a % b : a; }
F demo_quotient(U a, U b) { return b ? a / b : 0; }
F demo_gcd(U a, U b) {
    while (b) { U next = a % b; a = b; b = next; }
    return a;
}
F demo_steps(U a, U b) {
    for (U i = 0; i < (b & 15); ++i)
        a = a * 3 + i;
    return a;
}
F demo_piecewise(U a, U b) {
    if (a < 6) return b + 8;
    if (a < 32) return b * a;
    return b - a;
}
F demo_wrap(U a, U b) { return a + b < a; }
F demo_isbit(U a, U b) { return (a >> (b & 63)) & 1; }
F demo_mean(U a, U b) { return (a & b) + ((a ^ b) >> 1); }
