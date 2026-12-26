"""Check print-local formatting against the native trial command."""
from pathlib import Path
import sys
import tempfile

from decompiler_native_check import LOW, fixture, run


def check(binary):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "formats.xml"
        # mov eax, 17 / ret. The same function is printed under four settings.
        fixture(path, chunks=[(LOW, "b811000000c3")], symbols=[(LOW, "sample17")],
                script=["lo fu sample17", "dec", "print C", "option integerformat dec",
                        "print C", "option integerformat hex", "print C",
                        "option integerformat best", "print C"])
        output = run(binary, "trial", path)
        expected = "".join("uint64_t sample17(void) {\n    return " + value + ";\n}\n"
                           for value in ("0x11", "17", "0x11", "0x11"))
        if output != expected:
            raise AssertionError((expected, output))


if __name__ == "__main__":
    check(sys.argv[1])
