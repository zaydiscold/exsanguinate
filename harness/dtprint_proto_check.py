"""Exercise scalar declarations through datatest trial on synthetic x86-64 functions."""

from pathlib import Path
import sys
import tempfile

from decompiler_native_check import LOW, fixture, run


def check(binary, directory):
    path = directory / "prototype.xml"
    name = "sample"
    commands = [f"lo fu {name}", "dec", "print C"]

    def decl(result, params):
        return f"parse line extern {result} {name}({params});"

    def emit(code, script, *, image_symbol=True):
        symbols = [(LOW, name)] if image_symbol else []
        fixture(path, chunks=[(LOW, code)], symbols=symbols, script=script)
        return run(binary, "trial", path)

    def with_header(text, header):
        return header + "\n" + text.split("\n", 1)[1]

    # mov eax, 127 / ret
    constant = "b87f000000c3"
    baseline = emit(constant, commands)
    narrowed = with_header(baseline, "uint16_t sample(void) {")
    assert emit(constant, [decl("uint2", "void"), *commands]) == narrowed
    assert emit(constant, [*commands, decl("uint2", "void"), "print C"]) == baseline + narrowed
    assert emit(constant, [decl("uint2", "void"), decl("float8", "void"), *commands]) == baseline
    mapping = f"map fun r0x{LOW:x} {name}"
    mapped = [mapping, "dec", "print C"]
    assert emit(constant, [decl("uint2", "void"), *mapped], image_symbol=False) == baseline
    assert emit(constant, [mapping, decl("uint2", "void"), *mapped[1:]], image_symbol=False) == narrowed

    # movzx eax, dil / ret and movsx eax, di / ret.
    zero_extend = "400fb6c7c3"
    baseline = emit(zero_extend, commands)
    assert emit(zero_extend, [decl("uint1", "uint1"), *commands]) == with_header(
        baseline, "uint8_t sample(uint8_t a1) {"
    )
    for parameter in ("int1", "char", "uint8", "uint1 *", "uint1, uint1"):
        assert emit(zero_extend, [decl("uint1", parameter), *commands]) == baseline, parameter

    sign_extend = "0fbfc7c3"
    baseline = emit(sign_extend, commands)
    assert emit(sign_extend, [decl("int2", "int2"), *commands]) == with_header(
        baseline, "int16_t sample(int16_t a1) {"
    )

    # lea rax, [rdi + rsi] / ret reads both complete registers.
    addition = "488d0437c3"
    baseline = emit(addition, commands)
    assert emit(addition, [decl("int8", "int8, int8"), *commands]) == baseline
    assert emit(addition, [decl("uint8", "uint4, uint8"), *commands]) == baseline
    assert emit(addition, [decl("uint8", "uint8 left, int8 right"), *commands]) == (
        baseline.replace("a1", "left").replace("a2", "right")
    )
    print("Scalar prototype checks passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sang-dtprint-proto-") as directory:
        check(sys.argv[1], Path(directory))
