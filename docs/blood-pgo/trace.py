#!/usr/bin/python3
"""Temporary Apple Clang front end for the two optional PGO diagnostics."""
import os
from pathlib import Path
import re
import subprocess
import sys

clang = "/usr/bin/clang"
folder = Path(__file__).resolve().parent
args = sys.argv[1:]
stage = next((step for step in ("generate", "use")
              if any(s.startswith(f"-fprofile-{step}=") for s in args)), None)
for i, arg in enumerate(args):
    if not stage or not arg.endswith(".ll"):
        continue
    source = Path(arg).read_bytes()
    body = re.search(
        rb"^define (hidden|available_externally) (fastcc [^\n]+@blood\$std\.list_into\$[^\n]+\))[^\n]*\{\n.*?^\}",
        source, re.M | re.S)
    if not body:
        continue
    kind = "owner" if body[1] == b"hidden" else "mirror"
    path = folder / f"{kind}-{stage}.ll"
    if folder.name == "control":
        if kind == "mirror":
            path.write_bytes(source[:body.start()] + b"declare " + body[2] + source[body.end():])
            args[i] = str(path)
    else:
        path.write_bytes(source)
        if stage == "generate":
            inspect = args.copy()
            inspect.remove("-c")
            inspect[inspect.index("-o") + 1] = "-"
            ir = subprocess.check_output([clang, "-S", "-emit-llvm", *inspect])
            row = re.search(rb'^@"__profd_blood\$std\.list_into\$[^\n]+?\{ i64 -?\d+, i64 (\d+),', ir, re.M)
            if row:
                (folder / f"{kind}.hash").write_text(f"{kind} hash = 0x{int(row[1]):016x}\n")
os.execv(clang, [clang, *args])
