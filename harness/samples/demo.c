#include <stdint.h>

uint32_t gcd(uint32_t a, uint32_t b) {
    while (b) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

int64_t clampsum(const int32_t *v, int n, int lo, int hi) {
    int64_t s = 0;
    for (int i = 0; i < n; ++i) {
        int x = v[i];
        if (x < lo) x = lo;
        if (x > hi) x = hi;
        s += x;
    }
    return s;
}

int main(void) {
    int32_t v[4] = {1, 50, -9, 7};
    return (int)(gcd(84, 36) + clampsum(v, 4, 0, 10));
}
