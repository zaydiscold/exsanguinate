"""Check native ar listing, symbol indexes and explicit member export."""
import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


MAGIC = b"!<arch>\n"


def run(*args, cwd=None):
    result = subprocess.run(args, cwd=cwd, capture_output=True, timeout=30)
    assert result.returncode == 0 and not result.stderr, (args, result)
    return result.stdout


def refuse(binary, *args, message=None):
    result = subprocess.run([binary, "library", *args], capture_output=True, timeout=5)
    assert result.returncode in (1, 2) and not result.stdout, (args, result)
    assert result.stderr and (message is None or message.encode() in result.stderr), result


def report(binary, archive):
    result = json.loads(run(binary, "library", archive))
    assert result["format"] == "ar", result
    assert [row["id"] for row in result["members"]] == list(range(len(result["members"]))), result
    headers = {row["id"]: row["header_offset"] for row in result["members"]}
    assert all(headers[row["member_id"]] == row["header_offset"] for row in result["symbols"]), result
    return result


def archive_map(llvm_nm, archive):
    lines = run(llvm_nm, "--print-armap", archive).decode().splitlines()
    assert lines[0] == "Archive map", lines
    return Counter(tuple(line.split(" in ", 1)) for line in lines[1:lines.index("")])


def compiler_archives(binary, directory, clang, llvm_ar, llvm_nm):
    sources = [
        ("a.o", "x86_64-unknown-linux-gnu", "int library_alpha(void) { return 7; }"),
        ("archive_long_name_probe_macho.o", "arm64-apple-macos11",
         "int library_beta(void) { return 13; } int library_gamma = 17;"),
    ]
    objects = []
    for name, target, code in sources:
        source = directory / (name + ".c")
        source.write_text(code + "\n")
        run(clang, "-target", target, "-c", source.name, "-o", name, cwd=directory)
        objects.append(name)

    for kind, tables in (("gnu", ["/", "//"]), ("bsd", ["__.SYMDEF"]), ("darwin", ["__.SYMDEF"])):
        path = directory / f"{kind}.a"
        run(llvm_ar, f"--format={kind}", "rcs", path.name, *objects, cwd=directory)
        original = path.read_bytes()
        listing = report(binary, path)
        names = [row["name"] for row in listing["members"]]
        assert names == objects == run(llvm_ar, "t", path).decode().splitlines(), listing
        assert [row["name"] for row in listing["tables"]] == tables, listing
        assert len(listing["symbols"]) == 3, listing
        indexed = Counter((row["name"], names[row["member_id"]]) for row in listing["symbols"])
        assert indexed == archive_map(llvm_nm, path), listing
        for row in listing["members"]:
            name = row["name"]
            assert (row["timestamp"], row["uid"], row["gid"], row["mode"]) == (0, 0, 0, 0o644), row
            at = row["data_offset"]
            size = row["size"]
            assert at >= row["header_offset"] + 60, row
            assert row["stored_size"] == size + (at - row["header_offset"] - 60), row
            if kind == "gnu":
                assert at == row["header_offset"] + 60, row
            if kind != "gnu" and name == objects[1]:
                assert at > row["header_offset"] + 60, row
            extracted = directory / f"{kind}-{row['id']}.out"
            assert run(binary, "library", "export", path, str(row["id"]), extracted) == b""
            assert extracted.stat().st_mode & 0o177 == 0, extracted
            assert (extracted.read_bytes() == original[at:at + size] ==
                    run(llvm_ar, "p", path, name) == (directory / name).read_bytes()), row
        assert path.read_bytes() == original

    unindexed = directory / "unindexed.a"
    run(llvm_ar, "--format=gnu", "rcS", unindexed.name, objects[0], cwd=directory)
    listing = report(binary, unindexed)
    assert not listing["tables"] and not listing["symbols"] and len(listing["members"]) == 1, listing

    thin = directory / "thin.a"
    run(llvm_ar, "--format=gnu", "rcsT", thin.name, *objects, cwd=directory)
    assert run(llvm_ar, "t", thin, cwd=directory).decode().splitlines(), thin
    refuse(binary, thin, message="members are external")
    destination = directory / "thin.out"
    refuse(binary, "export", thin, "0", destination, message="members are external")
    assert not destination.exists()


def member(label, data, *, mode=b"644", pad=b"\n"):
    header = b"".join((label.ljust(16), b"0".ljust(12), b"0".ljust(6), b"0".ljust(6),
                       mode.ljust(8), str(len(data)).encode().ljust(10), b"`\n"))
    assert len(header) == 60
    return header + data + (pad if len(data) % 2 else b"")


def inline_member(name, data):
    inline = name + b"\0"
    return member(f"#1/{len(inline)}".encode(), inline + data)


def index_layouts(binary, directory):
    for width, endian, label in [(4, "big", b"/"), (8, "big", b"/SYM64/"),
                                 (4, "little", b"__.SYMDEF"),
                                 (4, "big", b"__.SYMDEF SORTED"),
                                 (8, "little", b"__.SYMDEF_64"),
                                 (8, "big", b"__.SYMDEF_64 SORTED")]:
        names = b"wide\0alias\0"
        gnu = label.startswith(b"/")
        def pack(n):
            return n.to_bytes(width, endian)

        def index(offset):
            if gnu:
                return member(label, pack(2) + pack(offset) * 2 + names)
            entries = pack(0) + pack(offset) + pack(5) + pack(offset)
            return inline_member(label, pack(len(entries)) + entries + pack(len(names)) + names)

        offset = len(MAGIC) + len(index(0))
        path = directory / f"index-{label.hex()}-{endian}.a"
        path.write_bytes(MAGIC + index(offset) + member(b"one.o/", b"byte payload"))
        listing = report(binary, path)
        assert listing["members"][0]["header_offset"] == offset, listing
        assert listing["tables"][0]["name"].encode() == label, listing
        assert [(row["name"], row["member_id"]) for row in listing["symbols"]] == [("wide", 0), ("alias", 0)], listing
        path.write_bytes(MAGIC + index(offset + 1) + member(b"one.o/", b"byte payload"))
        refuse(binary, path, message="symbol index")


def validation(binary, directory):
    archive = directory / "manual.a"
    archive.write_bytes(MAGIC)
    assert report(binary, archive) == {"format": "ar", "members": [], "tables": [], "symbols": []}
    source = MAGIC + member(b"repeat.o/", b"x") + member(b"repeat.o/", b"yz") + member(b"../side.o/", b"q")
    archive.write_bytes(source)
    listing = report(binary, archive)
    assert [row["name"] for row in listing["members"]] == ["repeat.o", "repeat.o", "../side.o"], listing
    destination = directory / "explicit.out"
    for id_, data in (("1", b"yz"), ("2", b"q")):
        assert run(binary, "library", "export", archive, id_, destination) == b""
        assert destination.read_bytes() == data
        refuse(binary, "export", archive, "0", destination)
        assert destination.read_bytes() == data
        destination.unlink()
    refuse(binary, "export", archive, "0", archive)
    refuse(binary, "export", archive, "3", destination, message="numeric member ID")
    refuse(binary, "export", archive, "../side.o", destination, message="numeric member ID")
    refuse(binary, "export", archive, "18446744073709551616", destination, message="numeric member ID")
    refuse(binary, "export", archive, "0", "-", message="usage")
    assert archive.read_bytes() == source and not destination.exists()

    destination.symlink_to(directory / "absent")
    refuse(binary, "export", archive, "0", destination)
    assert destination.is_symlink() and not destination.exists()
    destination.unlink()
    destination.symlink_to(archive)
    refuse(binary, destination)
    refuse(binary, "export", archive, "0", destination)
    destination.unlink()
    assert archive.read_bytes() == source

    bad = [
        (b"!<arch>", "archive"),
        (MAGIC + b"garbage", "archive"),
        (source[:-1], "archive"),
        (source + b"\n", "archive"),
        (MAGIC + member(b"x.o/", b"x", pad=b" "), "padding"),
        (MAGIC + member(b"x.o/", b"x", mode=b"689"), "header"),
        (MAGIC + member(b"/0", b"x"), "archive"),
        (MAGIC + member(b"//", b"abcdef/\n") + member(b"/1", b"x"), "name"),
        (MAGIC + member(b"//", b"abcdef\n") + member(b"/0", b"x"), "name"),
        (MAGIC + member(b"//", b"") + member(b"//", b""), "name"),
        (MAGIC + member(b"#1/7", b"ok\0bad\0x"), "name"),
        (MAGIC + member(b"/", b"\xff" * 4), "symbol index"),
        (MAGIC + member(b"/", b"\0" * 4) + member(b"/", b"\0" * 4), "symbol index"),
        (MAGIC + member(b"/", b"\0" * 4 + b"bad padding"), "symbol index"),
        (MAGIC + member(b"/", b"\x00\x00\x00\x01" + b"\x00\x00\x00\x50" + b"missing nul")
         + member(b"x.o/", b"x"), "symbol index"),
        (MAGIC + inline_member(b"__.SYMDEF", b"\xff" * 8), "symbol index"),
    ]
    for data, message in bad:
        archive.write_bytes(data)
        refuse(binary, archive, message=message)
        refuse(binary, "export", archive, "0", destination, message=message)
        assert not destination.exists() and archive.read_bytes() == data

    with archive.open("wb") as stream:
        stream.truncate(128 * 1024 * 1024 + 1)
    refuse(binary, archive)
    assert not list(directory.glob(".*.tmp*"))


def find_tool(parser, name, override=None):
    locations = [override] if override else [shutil.which(name), f"/opt/homebrew/opt/llvm/bin/{name}"]
    for location in locations:
        if location and Path(location).is_file():
            return str(Path(location).absolute())
    parser.error(f"Install {name} or pass --{name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--clang")
    parser.add_argument("--llvm-ar")
    parser.add_argument("--llvm-nm")
    args = parser.parse_args()
    clang = find_tool(parser, "clang", args.clang)
    llvm_ar = find_tool(parser, "llvm-ar", args.llvm_ar)
    llvm_nm = find_tool(parser, "llvm-nm", args.llvm_nm)
    with tempfile.TemporaryDirectory(prefix="exsanguinate-library-") as tmp:
        directory = Path(tmp)
        binary = args.binary.resolve(strict=True)
        compiler_archives(binary, directory, clang, llvm_ar, llvm_nm)
        index_layouts(binary, directory)
        validation(binary, directory)
    print("library check passed (GNU/BSD/Darwin member order, symbol maps, export and refusals)")


if __name__ == "__main__":
    main()
