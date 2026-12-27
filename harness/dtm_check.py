"""Read installed Ghidra archives through the Exsanguinate type browser."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

BASE = Path("/Applications/ghidra_12.0.3/Ghidra/Features/Base/data")


def query(binary, archive, *args, status=0):
    command = [binary, "types", archive, *args]
    result = subprocess.run(command, capture_output=True, timeout=45)
    if result.returncode != status:
        raise AssertionError((command, status, result.returncode, result.stderr[:500]))
    if status == 2:
        if result.stdout or not result.stderr:
            raise AssertionError("Invalid inputs must fail before writing JSON")
        return None
    return json.loads(result.stdout)


def check(binary, root):
    rust = root / "typeinfo/rust/rust-common.gdt"
    emu = root / "pcodetest/EmuTesting.gdt"
    generic = root / "typeinfo/generic/generic_clib.gdt"
    summaries = query(binary, rust)
    if [(e["name"], e["size"], e["components"]) for e in summaries] != [
        ("String", 24, 3), ("Str", 16, 2)
    ]:
        raise AssertionError(summaries)
    if query(binary, rust, "--search", "sTRiNg") != summaries[:1]:
        raise AssertionError("Case-insensitive name search")
    if query(binary, rust, "--search", "COMMON-TYPES.H/") != summaries:
        raise AssertionError("Category path search")
    if query(binary, rust, "--search", "absent") != []:
        raise AssertionError("Empty search")
    if query(binary, rust, "absent", status=1) != []:
        raise AssertionError("Missing exact match")
    string, = query(binary, rust, "/rust-common-types.h/String")
    if query(binary, rust, "String") != [string]:
        raise AssertionError("A full path and unique name must identify the same record")
    if string["category"] != "/rust-common-types.h" or string["alignment"] != 8:
        raise AssertionError(string)
    layout = [(m["name"], m["offset"], m["length"], m["ordinal"], m["type"])
              for m in string["members"]]
    if layout != [("data_ptr", 0, 8, 0, "u8 *"), ("size", 8, 8, 1, "usize"),
                  ("capacity", 16, 8, 2, "usize")]:
        raise AssertionError(layout)
    function, = query(binary, emu, "/FunctionInfo")
    if function["category"] != "/" or function["kind"] != "struct" or function["size"] != 12:
        raise AssertionError(function)
    if [(m["name"], m["offset"]) for m in function["members"]] != [
        ("name", 0), ("func", 4), ("numTest", 8)
    ]:
        raise AssertionError(function)
    # A union's stored component count need not equal its number of member records.
    union = next(e for e in query(binary, generic, "pthread_attr_t")
                 if e["id"] == "0x0100000000000005")
    if union["kind"] != "union" or union["size"] != 36 or union["components"] != 0:
        raise AssertionError(union)
    if [(m["name"], m["offset"], m["length"]) for m in union["members"]] != [
        ("__size", 0, 36), ("__align", 0, 4)
    ]:
        raise AssertionError(union)
    query(binary, rust, "--search", status=2)
    with tempfile.TemporaryDirectory(prefix="sanguinate-dtm-") as work:
        truncated = Path(work) / "bad.gdt"
        with rust.open("rb") as source:
            truncated.write_bytes(source.read(80))
        query(binary, truncated, status=2)
    print("Type browser passed listing, search, path and name lookup, three layouts and error handling")


def check_installed(binary, root):
    archives = sorted(root.rglob("*.gdt"))
    if not archives:
        raise AssertionError(f"No .gdt files in {root}")
    count = duplicates = 0
    for archive in archives:
        browser = query(binary, archive)
        raw = subprocess.run([binary, "packed", "types", archive], check=True,
                             capture_output=True, timeout=45)
        expected = json.loads(raw.stdout)
        observed = [{k: item[k] for k in ("name", "kind", "size", "components")} for item in browser]
        if observed != expected:
            raise AssertionError(f"Browser and primary records disagree in {archive}")
        paths = {entry["id"]: entry["path"] for entry in browser}
        if len(paths) != len(browser) or not all(path.startswith("/") for path in paths.values()):
            raise AssertionError(f"Bad IDs or category paths in {archive}")
        count += len(browser)
        if not browser:
            continue
        by_name = {}
        for entry in browser:
            by_name.setdefault(entry["name"], []).append(entry)
        key = max(by_name, key=lambda k: len(by_name[k]))
        detail = query(binary, archive, key)
        if [item["id"] for item in detail] != [item["id"] for item in by_name[key]]:
            raise AssertionError(f"Missing definitions for {key} in {archive}")
        if len(detail) > 1:
            duplicates += 1
        for item in detail:
            if query(binary, archive, item["path"]) != [item]:
                raise AssertionError(f"Ambiguous path {item['path']} in {archive}")
            ordinals = [member["ordinal"] for member in item["members"]]
            if ordinals != sorted(ordinals):
                raise AssertionError(f"Unordered members for {item['path']}")
    print(f"{count} summaries across {len(archives)} archives, "
          f"duplicate names resolved by path in {duplicates} archives")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--root", type=Path, default=BASE)
    parser.add_argument("--all", action="store_true", help="also check every installed archive")
    options = parser.parse_args()
    check(options.binary.resolve(), options.root)
    if options.all:
        check_installed(options.binary.resolve(), options.root)
