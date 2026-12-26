"""Check native program browsing against a headless Ghidra export with two RAM segments."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib


def export(work):
    data = work / "data.bin"
    data.write_bytes(bytes.fromhex("00117f80ff5ac3e44201deadbeef007e"))
    archive = work / "program.gzf"
    command = [
        "analyzeHeadless", work, "Seed", "-import", data, "-loader", "BinaryLoader",
        "-processor", "x86:LE:64:default", "-noanalysis", "-deleteProject",
        "-scriptPath", Path(__file__).resolve().parent / "ghidra", "-postScript",
        "SangGzf.java", archive,
    ]
    p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=120)
    if p.returncode or "SangGzf.java> SANG_GZF_READY" not in p.stdout:
        raise SystemExit(f"Fixture export failed\n{p.stdout[-2400:]}")
    return archive


def unsupported_space(archive, dest):
    # Change the second ADDRESS MAP row only, retaining a valid packed envelope.
    packed = archive.read_bytes()
    start = packed.index(b"FOLDER_ITEM") + 11
    raw = zlib.decompress(packed[start:-16], -15)
    row = struct.pack(">I3sIB", 3, b"ram", 1, 0)
    assert raw.count(row) == 1
    changed = raw.replace(row, row.replace(b"ram", b"xyz"))
    encoder = zlib.compressobj(wbits=-15)
    data = encoder.compress(changed) + encoder.flush()
    dest.write_bytes(packed[:start] + data +
                     struct.pack("<IIII", 0x08074b50, zlib.crc32(changed), len(data), len(changed)))


def check(sang, archive, work):
    result = json.loads(subprocess.check_output([sang, "program", archive], timeout=20))
    assert result["name"] == "data.bin" and result["language"] == "x86:LE:64:default", result
    assert int(result["image_base"], 16) == 0x140000000
    blocks = sorted((int(b["start"], 16), int(b["start_key"], 16), b["name"], b["size"],
                     b["permissions"]) for b in result["memory"])
    assert blocks == [(0x140000000, 0x2000000000000000, "ram", 16, "rwx"),
                      (0x240002000, 0x2000000100002000, "extra", 32, "r")], blocks
    initialized = {b["name"]: b["initialized"] for b in result["memory"]}
    assert initialized["ram"] is True and initialized["extra"] is False, initialized
    labels = sorted((int(s["address"], 16), int(s["address_key"], 16), s["name"], s["kind"])
                    for s in result["symbols"])
    assert labels == [(0x140000003, 0x2000000000000003, "data_A&B", "label"),
                      (0x24000200c, 0x200000010000200c, "otherLabel", "label")], labels
    comments = sorted((int(c["address"], 16), int(c["address_key"], 16), c["type"], c["text"])
                      for c in result["comments"])
    assert comments == [(0x140000003, 0x2000000000000003, "PRE", "first & café\nline two"),
                        (0x24000200c, 0x200000010000200c, "EOL", "second")], comments
    bad = work / "unsupported.gzf"
    unsupported_space(archive, bad)
    subprocess.run([sang, "packed", "tables", bad], check=True, stdout=subprocess.DEVNULL, timeout=20)
    p = subprocess.run([sang, "program", bad], capture_output=True, timeout=20)
    assert p.returncode == 1 and p.stderr and not p.stdout, p
    print("Ghidra program passed: 2 blocks, 2 labels, 2 comments, rebasing and unsupported space")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang")
    parser.add_argument("archive", nargs="?", type=Path, help="reuse the SangGzf fixture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sang-gzf-") as directory:
        work = Path(directory)
        check(args.sang, args.archive or export(work), work)
