// Small numeric kernels for repeatable instruction and p-code comparisons.
typedef unsigned long Word;

Word sum_positive(const long *data, Word n) {
    Word sum = 0;
    for (Word i = 0; i < n; ++i)
        if (data[i] > 0) sum += data[i];
    return sum;
}

void histogram(const unsigned char *data, Word n, Word *bins) {
    for (Word i = 0; i < n; ++i) ++bins[data[i]];
}

Word lower_bound(const Word *data, Word n, Word value) {
    Word lo = 0;
    while (lo < n) {
        Word mid = lo + (n - lo) / 2;
        if (data[mid] < value) lo = mid + 1;
        else n = mid;
    }
    return lo;
}
