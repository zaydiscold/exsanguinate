// Oracle driver for Ghidra's prettyprint.cc, printlanguage.cc, and printc.cc.
#include "capability.hh"
#include "printc.hh"
#include "raw_arch.hh"
#include "sleigh.hh"

#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>

using namespace ghidra;
using Word = uint64_t;

static Word random_word(Word &state) {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return state * UINT64_C(2685821657736338717);
}

class DisplayType : public TypeBase {
public:
    DisplayType(int size, type_metatype meta, uint4 format) : TypeBase(size, meta) {
        setDisplayFormat(format);
    }
};

class Printer : public PrintC {
public:
    explicit Printer(Architecture *arch) : PrintC(arch, "c-language") {}

    void start(std::ostream *stream, int width) {
        clear();
        emit->setMaxLineSize(width);
        emit->setOutputStream(stream);
    }

    Emit &stream() { return *emit; }

    static const OpToken *pick_1(Word word);
    static const OpToken *pick_2(Word word);

    void operand(const std::string &text, bool blank) {
        pushAtom(Atom(text, blank ? blanktoken : syntax, EmitMarkup::no_color));
    }

    void operator_token(const OpToken *op) { pushOp(op, nullptr); }

    void integer(Word value, int size, bool signed_value, int base, Word choice) {
        const unsigned formats[] = {0, Symbol::force_hex, Symbol::force_dec, Symbol::force_oct,
                                    Symbol::force_bin, Symbol::force_char};
        DisplayType type(size, signed_value ? TYPE_INT : TYPE_UINT, formats[base]);
        Varnode constant(size, Address(), &type);
        new HighVariable(&constant);  // The Varnode destructor owns its final HighVariable.
        if ((choice >> 18) & 1) constant.setUnsignedPrint();
        if ((choice >> 19) & 1) constant.setLongPrint();
        sizeSuffix = "LL";
        unsetMod(force_hex | force_dec);
        if (!((choice >> 16) & 1)) setMod(force_hex);
        if ((choice >> 17) & 1) setMod(force_dec);
        push_integer(value, size, signed_value, syntax, &constant, nullptr);
    }

    void floating(Word bits, int size, bool scientific) {
        unsetMod(force_scinote);
        if (scientific) setMod(force_scinote);
        push_float(bits, size, syntax, nullptr, nullptr);
    }

    void unicode(std::ostream &s, int code) { printUnicode(s, code); }

    void string_literal(std::ostream &s, const std::vector<uint1> &bytes, int width, bool big, bool wide, bool truncated) {
        if (wide) s << 'L';
        s << '"';
        escapeCharacterData(s, bytes.data(), bytes.size(), width, big);
        s << (truncated ? "...\" /* TRUNCATED STRING LITERAL */" : "\"");
    }
};

const OpToken *Printer::pick_1(Word word) {
    const OpToken *ops[] = {
        &hidden, &bitwise_not, &boolean_not, &unary_minus, &unary_plus, &addressof,
        &dereference, &ptr_expr,
    };
    return ops[word % 8];
}

const OpToken *Printer::pick_2(Word word) {
    const OpToken *ops[] = {
        &scope, &object_member, &pointer_member, &subscript, &function_call, &typecast,
        &multiply, &divide, &modulo, &binary_plus, &binary_minus, &shift_left,
        &shift_right, &shift_sright, &less_than, &less_equal, &greater_than, &greater_equal,
        &equal, &not_equal, &bitwise_and, &bitwise_xor, &bitwise_or, &boolean_and,
        &boolean_xor, &boolean_or, &assignment, &comma, &new_op, &multequal,
        &divequal, &remequal, &plusequal, &minusequal, &leftequal, &rightequal,
        &andequal, &orequal, &xorequal, &type_expr_space, &type_expr_nospace, &array_expr,
        &enum_cat,
    };
    return ops[word % 43];
}

static const std::string &name(Word word) {
    static const std::string options[] = {"a", "buffer", "index", "longer_variable_name", "0x20", "value",
                                          "element_number_42", "offset", "char", "table_pointer", "élément"};
    return options[word % 11];
}

static void expression(Printer &printer, Word &state, Word depth) {
    const Word choice = random_word(state);
    const Word word = random_word(state);
    if (depth == 0 || choice % 9 < 2) {
        const bool blank = choice % 13 == 0;
        printer.operand(blank ? "" : name(word), blank);
    } else if (choice % 9 < 4) {
        printer.operator_token(Printer::pick_1(word));
        expression(printer, state, depth - 1);
    } else {
        printer.operator_token(Printer::pick_2(word));
        expression(printer, state, depth - 1);
        expression(printer, state, depth - 1);
    }
}

static void token_stream(Emit &emit, Word &state, Word depth, Word count, bool comment) {
    for (Word i = 0; i < count; ++i) {
        const Word word = random_word(state);
        const Word action = word % 11;
        if (depth == 0 && ((action >= 4 && action <= 6) || action == 8)) {
            emit.print(name(word >> 8));
            continue;
        }
        switch (action) {
        case 0: emit.print(name(word >> 8)); break;
        case 1: emit.spaces(word % 4, (word >> 8) % 7); break;
        case 2: emit.tagLine(); break;
        case 3: emit.tagLine((word >> 8) % 25); break;
        case 4: {
            const int id = emit.openGroup();
            token_stream(emit, state, depth - 1, (word >> 8) % 9, comment);
            emit.closeGroup(id);
            break;
        }
        case 5: {
            const bool bracket = ((word >> 8) & 1) == 0;
            const int id = emit.openParen(bracket ? "[" : "(");
            token_stream(emit, state, depth - 1, (word >> 9) % 9, comment);
            emit.closeParen(bracket ? "]" : ")", id);
            break;
        }
        case 6: {
            const int id = emit.startIndent();
            token_stream(emit, state, depth - 1, (word >> 8) % 9, comment);
            emit.stopIndent(id);
            break;
        }
        case 7: emit.endBlock(emit.beginBlock(nullptr)); break;
        case 8:
            if (comment) emit.print("///");
            else {
                const int id = emit.startComment();
                token_stream(emit, state, depth - 1, (word >> 8) % 9, true);
                emit.stopComment(id);
            }
            break;
        case 9: emit.print(""); break;
        default: {
            std::string text = "word";
            for (Word j = 0; j < (word >> 8) % 30; ++j) text += "word";
            emit.print(text);
            break;
        }
        }
    }
}

static void literal_case(Printer &printer, std::ostream &output, Word index, Word &state) {
    const Word choice = random_word(state);
    const Word word = random_word(state);
    const Word detail = random_word(state);
    const int size = 1 << (choice % 4);
    if (index % 4 == 0) {
        const int base = (choice >> 8) % 6;
        const Word value = base == 5 && size > 1 && (detail & 1) ? word % 0x110000
                           : base == 0 && (detail & 1) ? (word % 100) * 100 + detail % 2 * 99
                           : word & calc_mask(size);
        printer.integer(value, size, ((choice >> 20) & 1) != 0, base, choice);
    } else if (index % 4 == 1) {
        const int float_size = index % 19 == 0 ? 16 : choice & 1 ? 4 : 8;
        const Word edges32[] = {0x80000000, 0x7f800000, 0xff800000, 0x7fc00000, 0xffc00000, 0};
        const Word edges64[] = {0x8000000000000000, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 0xfff8000000000000, 0};
        const Word *edges = float_size == 4 ? edges32 : edges64;
        printer.floating(index % 6 == 1 ? edges[word % 6] : word, float_size, (choice & 2) != 0);
    } else if (index % 4 == 2) {
        const int special[] = {0, 7, 8, 9, 10, 11, 12, 13, 34, 39, 92, 127, 0xd800, 0xfffc, 0x3000, 0xfeff};
        printer.unicode(output, choice & 1 ? word % 0x11ffff : special[detail % 16]);
    } else {
        const int widths[] = {1, 2, 4};
        const int width = widths[detail % 3];
        const bool big = choice & 1, terminated = choice & 2, truncated = choice & 4, wide = choice & 8;
        std::vector<uint1> bytes;
        const Word codepoints[] = {65, 10, 34, 39, 92, 0x80, 0xe9, 0x202f, 0x1f642, 0xfffc, 0x10ffff, 0x3000, 0x5d0, 0x2fa25};
        const auto unit = [&](Word value) {
            for (int j = 0; j < width; ++j) {
                bytes.push_back(uint1(value >> ((big ? width - 1 - j : j) * 8)));
            }
        };
        for (Word i = 0; i < word % 16; ++i) {
            const Word code = codepoints[random_word(state) % 14];
            if (width == 1) {
                std::ostringstream encoded;
                StringManager::writeUtf8(encoded, code);
                const std::string utf8 = encoded.str();
                bytes.insert(bytes.end(), utf8.begin(), utf8.end());
            } else if (width == 4 || code <= 0xffff) unit(code);
            else {
                unit(0xd800 + ((code - 0x10000) >> 10));
                unit(0xdc00 + ((code - 0x10000) & 1023));
            }
        }
        if (terminated) unit(0);
        printer.string_literal(output, bytes, width, big, wide, truncated);
    }
}

static void hex_text(const std::string &text) {
    static const char hex[] = "0123456789abcdef";
    for (unsigned char byte : text) std::cout << hex[byte >> 4] << hex[byte & 15];
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    std::ios::sync_with_stdio(false);
    const std::string mode = argv[1];
    if (mode != "expr" && mode != "tokens" && mode != "literal") return 2;
    const Word count = std::stoull(argv[2]);
    const Word first = std::stoull(argv[3]);
    CapabilityPoint::initializeAll();
    RawBinaryArchitecture arch("", "", &std::cerr);
    auto translator = new Sleigh(nullptr, nullptr);
    translator->setDefaultFloatFormats();
    arch.translate = translator;
    Printer printer(&arch);
    for (Word index = first; index < first + count; ++index) {
        Word state = index ^ UINT64_C(0x174349feaa6f09c7);
        std::ostringstream output;
        printer.start(&output, 20 + index % 181);
        Emit &emit = printer.stream();
        if (mode == "literal") literal_case(printer, output, index, state);
        else {
            const int document = emit.beginDocument();
            if (mode == "expr") expression(printer, state, index % 8);
            else {
                emit.setCommentFill(index & 1 ? " * " : "// ");
                if (index % 113 == 0) {
                    int groups[350];
                    for (int &group : groups) group = emit.openGroup();
                    emit.print(name(index));
                    for (int i = 349; i >= 0; --i) emit.closeGroup(groups[i]);
                }
                token_stream(emit, state, index % 5, 2 + index % 19, false);
            }
            emit.endDocument(document);
        }
        emit.flush();
        std::cout << index << ' ';
        hex_text(output.str());
        std::cout << '\n';
    }
}
