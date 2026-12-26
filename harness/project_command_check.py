"""Check project dispatch, error codes, escaping and read-only behavior."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def check(sang, root):
    doc = root / "demo.xml"
    payload = (
        b'<?xml version="1.0" standalone="yes"?>\n<?program_dtd version="1"?>\n'
        b'<!DOCTYPE PROGRAM [<!ELEMENT PROGRAM ANY>]>\n'
        b'<PROGRAM NAME="demo"><MEMORY_MAP>'
        b'<MEMORY_SECTION NAME="ram" START_ADDR="00" LENGTH="0x10" PERMISSIONS="rw">'
        b'<MEMORY_CONTENTS FILE_NAME="missing.bytes" FILE_OFFSET="0x0"/>'
        b'</MEMORY_SECTION></MEMORY_MAP>'
        b'<COMMENTS><COMMENT TYPE="pre" ADDRESS="01">A\\B\tC&#13;\nD</COMMENT></COMMENTS></PROGRAM>'
    )
    doc.write_bytes(payload)
    bad = root / "broken.xml"
    bad.write_text("<PROGRAM><COMMENTS></PROGRAM>")

    def run(status, *args):
        p = subprocess.run([sang, "project", *args], capture_output=True, timeout=10)
        if p.returncode != status or (status and (not p.stderr or p.stdout)):
            raise SystemExit(f"project {args!r} expected status {status}, got {p!r}")
        return p.stdout

    for args in [(), ("other", doc), ("summary", doc, doc), ("list",),
                 ("list", doc, doc, doc), ("diff", doc)]:
        run(2, *args)
    run(2, "diff", doc, root / "missing.xml")
    run(1, "list", bad)
    run(1, "diff", doc, bad)
    memory = json.loads(run(0, "summary", doc))["memory_map"]
    if memory["bytes"] != 16 or memory["initialized_bytes"] != 16:
        raise SystemExit(f"unexpected exported memory coverage {memory!r}")
    if run(0, "diff", doc, doc):
        raise SystemExit("identical projects produced differences")
    expected = b"comment\t01\tpre\t\t\t\t\tA\\\\B\\tC\\r\\nD\n"
    actual = run(0, "list", doc, "01")
    if actual != expected:
        raise SystemExit(f"expected {expected!r}, got {actual!r}")
    if doc.read_bytes() != payload or set(root.iterdir()) != {doc, bad}:
        raise SystemExit("project command changed input or created files")
    print("Project dispatch, failure statuses, escaping and read-only checks passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(sys.argv[1], Path(directory))
