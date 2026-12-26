"""Round-trip a Ghidra 12.0.3 packed program. Run with the path to sang."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def ghidra(source, mode, packed):
    loader = ["-loader", "BinaryLoader", "-processor", "x86:LE:64:default"] if mode == "export" else []
    command = [
        "analyzeHeadless", source.parent, mode, "-import", source, *loader, "-noanalysis",
        "-deleteProject", "-scriptPath", Path(__file__).resolve().parent / "ghidra",
        "-postScript", "SangPacked.java", mode, packed,
    ]
    p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=120)
    marker = re.search(r"SangPacked.java> SANG_PACKED (\S+) (\S+) (\d+) (\d+) ([a-f0-9]{64})", p.stdout)
    if p.returncode or not marker or "REPORT: Import succeeded" not in p.stdout:
        raise SystemExit(f"Ghidra {mode} failed\n{p.stdout[-2800:]}")
    name, kind, file_type, length, digest = marker.groups()
    return dict(name=name, content_type=kind, file_type=int(file_type), length=int(length)), digest


def check(sang, work):
    raw, source, output = (work / name for name in ("packed.bin", "source.gzf", "output.gzf"))
    raw.write_bytes(bytes.fromhex("00117f80ff5ac3e44201deadbeef007e").ljust(512, b"\0"))
    expected, digest = ghidra(raw, "export", source)
    original = source.read_bytes()
    notes = {7: "Packed <data> & café\nline two", 8: "long record " * 2000, 9: "indirect " * 600}
    wanted = {(0x2000000000000000 + i, "PRE"): notes.get(i, f"annotation {i}") for i in range(512)}
    for kind in ["EOL", "POST", "PLATE", "REPEATABLE"]:
        wanted[0x2000000000000007, kind] = kind
    comments = json.loads(subprocess.check_output([sang, "packed", "comments", source], timeout=30))
    actual = {(int(c["address_key"], 16), c["type"]): c["text"] for c in comments}
    if len(comments) != len(wanted) or actual != wanted:
        diff = next((k for k in wanted if wanted[k] != actual.get(k)), None)
        raise AssertionError(f"{len(comments)} comments, first difference at {diff}")
    info = json.loads(subprocess.check_output([sang, "packed", "info", source], timeout=30))
    for key, value in expected.items():
        if type(info.get(key)) is not type(value) or info[key] != value:
            raise SystemExit(f"packed info expected {expected!r}, got {info!r}")
    subprocess.run([sang, "packed", "repack", source, output], check=True, timeout=30)
    if source.read_bytes() != original or output.samefile(source):
        raise SystemExit("repack must preserve the original and write a separate file")
    if ghidra(output, "verify", output) != (expected, digest):
        raise SystemExit("Ghidra read different packed metadata or database bytes")
    print(f"Ghidra packed round trip passed for {expected['length']} database bytes, "
          "4 metadata fields, 512 program bytes and 516 comments across all five types")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sang-packed-") as directory:
        check(sys.argv[1], Path(directory))
