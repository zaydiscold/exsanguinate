// Oracle driver for Ghidra's rangeutil.cc, float.cc, and multiprecision.cc.
#include "rangeutil.hh"
#include "float.hh"
#include "multiprecision.hh"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>

using namespace ghidra;
using Word = uint64_t;

static Word random_word(Word &state) {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return state * UINT64_C(2685821657736338717);
}

static CircleRange random_range(Word &state, int size) {
    const Word mask = calc_mask(size);
    const Word kind = random_word(state) % 12;
    const int step = 1 << (random_word(state) % 6);
    const Word left = random_word(state) & mask;
    const Word right = ((random_word(state) & (Word(0) - step)) | (left % step)) & mask;
    if (kind == 0) return CircleRange(0, 0, size, 1);
    if (kind == 1) return CircleRange(left % step, left % step, size, step);
    if (kind <= 4) return CircleRange(left, size);
    if (kind == 5) return CircleRange(left, (left + step) & mask, size, step);
    return CircleRange(left, right, size, step);
}

static void field(Word value) { std::cout << ' ' << value; }

static void range_fields(const CircleRange &a) {
    field(a.isEmpty());
    if (a.isEmpty()) return;
    field(a.getMin());
    field(a.getEnd());
    field(a.getMask());
    field(a.getStep());
}

static void range_case(Word state, int size, Word kind) {
    const int other = size == 1 ? 2 : size / 2;
    const CircleRange x = random_range(state, size);
    const CircleRange y = random_range(state, kind % 4 == 0 ? other : size);
    const Word value = random_word(state) & calc_mask(size);
    const Word roll = random_word(state);
    const int slot = roll & 1;
    CircleRange a = x;
    Word code = 0;
    switch (kind) {
    case 0: code = a.intersect(y); break;
    case 1: code = a.circleUnion(y); break;
    case 2: code = a.minimalContainer(y, 32); break;
    case 3: code = a.invert(); break;
    case 4: {
        const Word lo = roll % (size * 8);
        const Word hi = (roll >> 8) % (size * 8);
        const Word band = (std::numeric_limits<Word>::max() >> (63 - hi)) &
                          (std::numeric_limits<Word>::max() << lo);
        code = a.setNZMask((roll & 1) == 0 ? band : value, size);
        break;
    }
    case 5: {
        const int step = 1 << (roll % 6);
        a.setStride(step, value % step);
        break;
    }
    case 6: {
        const int ops[] = {1, 24, 25, 37, 17, 18, 2};
        code = a.pullBackUnary(OpCode(ops[roll % 7]), std::min(size, other), std::max(size, other));
        break;
    }
    case 7: {
        const int ops[] = {11, 12, 13, 14, 15, 16, 19, 20, 21, 30, 31, 32, 2};
        const int op = ops[roll % 13];
        if ((op >= 11 && op <= 16) || op == 21) a = CircleRange((roll & 2) != 0);
        code = a.pullBackBinary(OpCode(op), op == 30 || op == 31 ? value % (size * 8) : value, slot, size, size);
        break;
    }
    case 8: {
        const int ops[] = {1, 64, 17, 18, 24, 25, 37, 46, 2};
        code = a.pushForwardUnary(OpCode(ops[roll % 9]), x, size, size == 8 ? size : size * 2);
        break;
    }
    case 9: {
        const int ops[] = {19, 66, 32, 29, 30, 31, 63, 11, 12, 13, 14, 15, 16, 21, 22, 23, 38, 39, 40, 41, 42, 43, 44, 2, 32};
        const int op = ops[roll % 25];
        const auto b = op == 29 || op == 30 || op == 31 ? CircleRange(value % (size * 8), size)
                     : op == 63 ? CircleRange(value % size, size) : y;
        code = a.pushForwardBinary(OpCode(op), x, b, size, size, 32);
        break;
    }
    case 10: code = a.pushForwardTrinary(slot == 0 ? CPUI_PTRADD : CPUI_LOAD, x, y, CircleRange(value, size), size, size, 32); break;
    case 11: a.widen(y, slot == 0); break;
    case 12: {
        OpCode op;
        uintb constant;
        int position;
        code = a.translate2Op(op, constant, position);
        if (code == 0) {
            field(op);
            field(constant);
            field(position);
        }
        break;
    }
    case 13: {
        field(a.getSize());
        field(a.getMaxInfo());
        field(a.getMax());
        uintb next = a.getMin();
        field(a.getNext(next));
        field(next);
        code = a.isSingle();
        break;
    }
    case 14:
        field(a.contains(value));
        field(a == y);
        code = a.contains(y);
        break;
    case 15:
        a.setRange(value, size);
        if (slot == 0) a.setFull(size);
        break;
    }
    field(code);
    range_fields(a);
}

static Word double_bits(double value) {
    Word bits;
    std::memcpy(&bits, &value, sizeof bits);
    return bits;
}

static double host_float(Word bits) {
    double value;
    std::memcpy(&value, &bits, sizeof value);
    return value;
}

static void float_case(Word state, int size, Word kind, Word index) {
    const FloatFormat format(size), other(12 - size);
    const Word mask = calc_mask(size);
    Word a = random_word(state) & mask;
    Word b = random_word(state) & mask;
    const Word hi = random_word(state);
    const Word lo = random_word(state);
    if (index % 16 < 8) {
        const Word edges32[] = {0, 1, 0x007fffff, 0x00800000, 0x7f7fffff, 0x7f800000, 0x7f800001, 0x7fc00000, 0x80000000, 0x80000001, 0x807fffff, 0x80800000, 0xff7fffff, 0xff800000, 0xffc00000, 0xbf000000};
        const Word edges64[] = {0, 1, 0x000fffffffffffff, 0x0010000000000000, 0x7fefffffffffffff, 0x7ff0000000000000, 0x7ff0000000000001, 0x7ff8000000000000, 0x8000000000000000, 0x8000000000000001, 0x800fffffffffffff, 0x8010000000000000, 0xffefffffffffffff, 0xfff0000000000000, 0xfff8000000000000, 0xbfe0000000000000};
        const Word *edges = size == 4 ? edges32 : edges64;
        a = edges[hi % 16];
        if (index % 4 == 0) b = edges[lo % 16];
    }
    const int int_width = 1 << (lo % 4);
    FloatFormat::floatclass type;
    switch (kind) {
    case 0: field(format.opEqual(a, b)); break;
    case 1: field(format.opNotEqual(a, b)); break;
    case 2: field(format.opLess(a, b)); break;
    case 3: field(format.opLessEqual(a, b)); break;
    case 4: field(format.opAdd(a, b)); break;
    case 5: field(format.opDiv(a, b)); break;
    case 6: field(format.opMult(a, b)); break;
    case 7: field(format.opSub(a, b)); break;
    case 8: field(format.opNan(a)); break;
    case 9: field(format.opNeg(a)); break;
    case 10: field(format.opAbs(a)); break;
    case 11: field(format.opSqrt(a)); break;
    case 12: field(format.opCeil(a)); break;
    case 13: field(format.opFloor(a)); break;
    case 14: field(format.opRound(a)); break;
    case 15: field(format.opTrunc(a, int_width)); break;
    case 16: field(format.opInt2Float(hi, int_width)); break;
    case 17: field(format.opFloat2Float(a, other)); break;
    case 18: field(format.getEncoding(host_float(hi))); break;
    case 19:
        field(double_bits(format.getHostFloat(a, &type)));
        field(type);
        break;
    case 20:
    case 21: std::cout << ' ' << format.printDecimal(format.getHostFloat(a, &type), kind == 21); break;
    case 22: field(format.convertEncoding(a, &format)); break;
    }
}

static bool word_case(Word state, int size) {
    uint8 x[] = {random_word(state), random_word(state)};
    uint8 y[] = {random_word(state), random_word(state)};
    const Word mix = random_word(state);
    if (!(mix & 1)) x[1] = 0;
    if (!(mix & 2)) y[1] = 0;
    if (!(mix & 4)) y[0] = (y[0] & 0xffffffff) | 1;
    uint8 out[2], remainder[2];
    add128(x, y, out);
    field(out[0]);
    field(out[1]);
    subtract128(x, y, out);
    field(out[0]);
    field(out[1]);
    leftshift128(x, out, mix % 129);
    field(out[0]);
    field(out[1]);
    field(uless128(x, y));
    field(ulessequal128(x, y));
    udiv128(x, y, out, remainder);
    using Wide = unsigned __int128;
    const Wide numerator = (Wide(x[1]) << 64) | x[0];
    const Wide divisor = (Wide(y[1]) << 64) | y[0];
    const Wide stock_q = (Wide(out[1]) << 64) | out[0];
    const Wide stock_r = (Wide(remainder[1]) << 64) | remainder[0];
    const Wide exact_q = numerator / divisor;
    const Wide exact_r = numerator % divisor;
    const bool stock_differs = stock_q != exact_q || stock_r != exact_r;
    if (stock_differs) {
        // In the single-digit division branch, m includes the added zero digit.
        // A four-digit numerator writes q[4], outside q[0..3]. In the pinned
        // arm64 object this write zeroes u[0], the numerator's low digit.
        const Wide zero_low_digit = numerator & ~Wide(0xffffffff);
        if ((x[1] >> 32) == 0 || y[1] != 0 || (y[0] >> 32) != 0 ||
            stock_q != zero_low_digit / divisor || stock_r != zero_low_digit % divisor) {
            std::cerr << "unexplained stock udiv128 result\n";
            std::exit(1);
        }
        out[0] = uint8(exact_q);
        out[1] = uint8(exact_q >> 64);
        remainder[0] = uint8(exact_r);
        remainder[1] = uint8(exact_r >> 64);
    }
    field(out[0]);
    field(out[1]);
    field(remainder[0]);
    field(remainder[1]);
    field(sign_extend(x[0], size, 8));
    field(byte_swap(x[0], size));
    field(leastsigbit_set(x[0]));
    field(mostsigbit_set(x[0]));
    field(count_leading_zeros(x[0]));
    field(coveringmask(x[0]));
    field(bit_transitions(x[0], size));
    field(popcount(x[0]));
    return stock_differs;
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    std::ios::sync_with_stdio(false);
    const std::string mode = argv[1];
    if (mode != "range" && mode != "float" && mode != "word") return 2;
    const Word count = std::stoull(argv[2]);
    const Word first = std::stoull(argv[3]);
    Word stock_division_differences = 0;
    for (Word index = first; index < first + count; ++index) {
        const Word seed = index ^ UINT64_C(0x92e5a5dc9b1fe44b);
        std::cout << index;
        if (mode == "float") float_case(seed, index & 1 ? 8 : 4, (index / 2) % 23, index);
        else {
            const int size = 1 << (index % 4);
            if (mode == "range") range_case(seed, size, (index / 4) % 16);
            else stock_division_differences += word_case(seed, size);
        }
        std::cout << '\n';
    }
    if (stock_division_differences != 0) {
        std::cerr << "word: " << stock_division_differences
                  << " stock division results explained by q[4] overwriting u[0]\n";
    }
}
