// Read six little-endian uint64 values per case on the arm64 Mac used by ghidra_engine.sh.
#include "opbehavior.hh"
#include <cstdint>
#include <iostream>

using namespace ghidra;

int main() {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);
    std::vector<OpBehavior *> ops;
    OpBehavior::registerInstructions(ops, nullptr);
    // Ghidra 12.0.3 registers placeholders for these two concrete operators.
    OpBehaviorPtradd add;
    OpBehaviorPtrsub sub;
    uint64_t row[6];
    while (std::cin.read(reinterpret_cast<char *>(row), sizeof(row))) {
        auto code = row[0], out = row[1], in = row[2];
        auto a = row[3], b = row[4], c = row[5];
        if (code >= ops.size() || !ops[code] || !in || !out || in > 8 || out > 8)
            return 2;
        if ((code == CPUI_INT_SDIV || code == CPUI_INT_SREM) && in == 8 &&
            a == (uint64_t(1) << 63) && b == UINT64_MAX)
            return 3;
        auto op = ops[code];
        try {
            uintb result;
            if (code == CPUI_PTRADD)
                result = add.evaluateTernary(out, in, a, b, c);
            else if (code == CPUI_PTRSUB)
                result = sub.evaluateBinary(out, in, a, b);
            else if (op->isUnary())
                result = op->evaluateUnary(out, in, a);
            else
                result = op->evaluateBinary(out, in, a, b);
            std::cout << result << '\n';
        } catch (const EvaluationError &) {
            if (b != 0 || code < CPUI_INT_DIV || code > CPUI_INT_SREM)
                throw;
            std::cout << "unknown\n";
        }
    }
    for (auto op : ops)
        delete op;
    return std::cin.eof() && !std::cin.gcount() ? 0 : 1;
}
