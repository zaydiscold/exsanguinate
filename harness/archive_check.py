"""Compare archive JSON against Ghidra's DomainFolder/DomainFile API on a disposable project."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

HARNESS = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS))
from slot import slot  # noqa: E402


def timed(command, timeout):
    result = subprocess.run(["/usr/bin/time", "-l", *command], capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise AssertionError(f"{command[0]} failed\n{result.stdout[-1600:]}\n{result.stderr[-1500:]}")
    elapsed = re.search(r"^\s*([0-9.]+) real\s+", result.stderr, re.M)
    rss = re.search(r"^\s*(\d+)\s+maximum resident set size", result.stderr, re.M)
    return result.stdout, f"{elapsed[1]} s, {int(rss[1]):,} bytes max RSS"


def canonical(data):
    data["folders"].sort()
    data["files"].sort(key=lambda row: row["path"])
    return data


def fixture(work):
    sample = work / "sample.bin"
    sample.write_bytes(bytes.fromhex("90 c3"))
    prefix = ["analyzeHeadless", work, "Demo", "-noanalysis"]
    with slot("ghidra"):
        timed([*prefix, "-import", sample, "-loader", "BinaryLoader",
               "-processor", "x86:LE:64:default"], 150)
    # Ghidra persists its index on close. Capture both a live journal and a clean archive.
    observations = []
    for mode in ("prepare", "snapshot", "inspect"):
        report = work / f"{mode}.json"
        command = [*prefix, "-scriptPath", HARNESS / "archive", "-preScript",
                   "ArchiveJudge.java", mode, report]
        if mode != "inspect":
            command.append(work / f"{mode}.gar")
        with slot("ghidra"):
            log, timing = timed(command, 150)
        if "ArchiveJudge.java> SANG_ARCHIVE_READY" not in log:
            raise AssertionError(log[-2400:])
        observations.append(canonical(json.loads(report.read_text())))
    reference = observations[-1]
    assert all(view == reference for view in observations)
    assert len(reference["folders"]) == 4 and len(reference["files"]) == 3
    assert any(row["read_only"] for row in reference["files"])
    assert all("Language ID" in row["metadata"] for row in reference["files"])
    with ZipFile(work / "prepare.gar") as z:
        ops = {line.partition(b":")[0] for line in z.read("idata/~journal.dat").splitlines()}
        assert ops == {b"FADD", b"FMV", b"FDEL", b"IADD", b"IMV", b"IDSET", b"IDEL"}, ops
    with ZipFile(work / "snapshot.gar") as z:
        assert "idata/~journal.dat" not in z.namelist()
    print("Ghidra headless project read and JSON export:", timing)
    return reference


def compare(sang, path, reference):
    text, timing = timed([sang, "archive", path], 30)
    result = canonical(json.loads(text))
    assert result == reference, f"unexpected archive output for {path.name}"
    print(path.name, timing)


def rewrite(dest, members, method=ZIP_DEFLATED):
    with ZipFile(dest, "w", compression=method) as z:
        for name, data in members.items():
            if data is not None:
                z.writestr(name, data)


def rejected(sang, path, reason=None):
    result = subprocess.run([sang, "archive", path], capture_output=True, timeout=20)
    assert result.returncode in (1, 2) and result.stderr and not result.stdout, result
    if reason:
        assert reason.encode() in result.stderr, (reason, result.stderr)


def check(sang, work, reference):
    def state():
        return {p.relative_to(work): (p.stat().st_size, p.stat().st_mtime_ns)
                for p in work.rglob("*")}

    before = state()
    for name in ("Demo.gpr", "Demo.rep", "snapshot.gar", "prepare.gar"):
        compare(sang, work / name, reference)
    assert before == state(), "inspection changed a project or archive"
    source = work / "snapshot.gar"
    with ZipFile(source) as z:
        members = {name: z.read(name) for name in z.namelist()}
    # Stored entries, Windows JarWriter separators and CRLF indexes.
    stored = work / "stored.gar"
    rewrite(stored, {key.replace("/", "\\"): value.replace(b"\n", b"\r\n")
                     if key.endswith("~index.dat") else value
                     for key, value in members.items()}, ZIP_STORED)
    compare(sang, stored, reference)
    index = "idata/~index.dat"
    prop = "idata/00/00000000.prp"
    db = "idata/00/~00000000.db/db.1.gbf"
    empty = work / "empty.gar"
    rewrite(empty, {"Demo.gpr": b"", "JAR_FORMAT": b"", index: members["versioned/~index.dat"],
                    "versioned/~index.dat": members["versioned/~index.dat"]})
    compare(sang, empty, {"project": "Demo", "folders": ["/"], "files": []})
    # A different storage bucket and a hidden temporary item must leave the visible tree intact.
    relocated = work / "relocated.gar"
    moved = members.copy()
    moved["idata/01/00000010.prp"] = moved.pop(prop)
    moved["idata/01/~00000010.db/db.1.gbf"] = moved.pop(db)
    moved[index] = re.sub(rb"NEXT-ID:[0-9a-f]+", b"NEXT-ID:11", moved[index])
    moved[index] = moved[index].replace(b"  00000000:", b"  00000000:.ghidra.tmp\n  00000010:")
    rewrite(relocated, moved)
    compare(sang, relocated, reference)
    # A higher numbered buffer wins even when an older one remains in the folder.
    newer = work / "newer.gar"
    rewrite(newer, {**members, db.replace("db.1.", "db.10."): members[db], db: b"stale"})
    expected = json.loads(json.dumps(reference))
    next(row for row in expected["files"] if row["path"] == "/sample.bin")["version"] = 10
    compare(sang, newer, expected)
    changed = work / "changed.gar"
    cases = [
        ({"JAR_FORMAT": None}, "MissingMarker"),
        ({"Demo.gpr": None}, "MissingMarker"),
        ({index: members[index].replace(b"VERSION=1", b"VERSION=5")}, "UnsupportedIndex"),
        ({index: members[index].replace(b"MD5:", b"BAD:")}, "InvalidIndex"),
        ({index: members[index].replace(b"00000000:", b"../00000:")}, "InvalidIndex"),
        ({"idata/~journal.dat": b"IMV:/missing:/new\n"}, "InvalidJournal"),
        ({"versioned/~index.dat": members[index]}, "VersionedProject"),
        ({prop: None}, "MissingMember"),
        ({prop: members[prop].replace(b"sample.bin", b"other.bin")}, "InvalidProperties"),
        ({prop: members[prop].replace(b'VALUE="0"', b'VALUE="2"')}, "UnsupportedFileType"),
        ({prop: b" " * 65537}, "SizeLimit"),
        ({db: None}, "DatabaseVersion"),
        ({db: members[db][:-1]}, "InvalidDatabase"),
        ({"../ignored": b""}, "InvalidZip"),
        ({"idata\\~index.dat": b""}, "InvalidZip"),
        ({prop: b"<FILE_INFO>"}, "InvalidProperties"),
        ({index: members[index].replace(b"sample.bin:", b"sample.bin:wrong")}, "InvalidProperties"),
    ]
    for changes, reason in cases:
        rewrite(changed, {**members, **changes})
        rejected(sang, changed, reason)
    raw = source.read_bytes()
    changed.write_bytes(raw[:-1])
    rejected(sang, changed, "InvalidZip")
    sentinel = bytearray(raw)
    end = raw.rindex(b"PK\x05\x06")
    sentinel[end + 8:end + 12] = b"\xff" * 4
    changed.write_bytes(sentinel)
    rejected(sang, changed, "UnsupportedZip")
    # Damage a stored index while retaining its original local/central CRC.
    broken = bytearray(stored.read_bytes())
    with ZipFile(stored) as z:
        entry = z.getinfo(index.replace("/", "\\"))
    start = entry.header_offset + 30 + len(entry.filename) + len(entry.extra)
    broken[start] ^= 1
    changed.write_bytes(broken)
    rejected(sang, changed, "InvalidZip")
    lock = work / "Demo.lock"
    lock.touch()
    rejected(sang, work / "Demo.gpr", "ProjectLocked")
    lock.unlink()
    shard = work / "Demo.rep/idata/00"
    shard.rename(work / "original")
    shard.symlink_to(work / "original", target_is_directory=True)
    rejected(sang, work / "Demo.rep", "UnsafePath")
    metadata = sum(len(row["metadata"]) for row in reference["files"])
    print(f"Matched 4 folders, 3 files, {metadata} metadata pairs across four Ghidra inputs, "
          f"four derived cases passed, {len(cases) + 5} invalid or unsupported inputs rejected.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="archive-", dir=HARNESS.parent / "build") as tmp:
        work = Path(tmp)
        check(args.sang.resolve(), work, fixture(work))


if __name__ == "__main__":
    main()
