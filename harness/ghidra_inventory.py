"""Inventory one installed Ghidra release. Run with --check to verify the saved manifest."""
import argparse
from collections import Counter
import json
from pathlib import Path
from zipfile import ZipFile

OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "ghidra-inventory.json"
RUNTIME = {"data", "lib", "os", "ghidra_scripts", "pypkg", "support"}
CPP = {".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}
SLEIGH = {".slaspec", ".sinc"}
COUNTS = ("files", "bytes", "runtime_files", "jars", "sla", "ldefs", "gdt", "source_zips",
          "java_files", "java_bytes", "cpp_files", "cpp_bytes", "sleigh_files", "sleigh_bytes",
          "java_zip_files", "java_zip_bytes")


def source(counts, suffix, size):
    kind = ("java" if suffix == ".java" else "cpp" if suffix in CPP
            else "sleigh" if suffix in SLEIGH else None)
    if kind:
        counts[kind + "_files"] += 1
        counts[kind + "_bytes"] += size


def module(root, folder, version):
    path = folder.relative_to(root)
    area = path.parts[1] if path.parts[0] == "Ghidra" else path.parts[0]
    counts = Counter()
    for file in folder.rglob("*"):
        if not file.is_file() or file.is_symlink():
            continue
        if any((folder / p / "Module.manifest").is_file()
               for p in file.relative_to(folder).parents if p != Path(".")):
            continue
        size = file.stat().st_size
        counts["files"] += 1
        counts["bytes"] += size
        if file.name.endswith("-src.zip"):
            counts["source_zips"] += 1
            with ZipFile(file) as archive:
                for member in archive.infolist():
                    if not member.is_dir():
                        source(counts, Path(member.filename).suffix, member.file_size)
                        if member.filename.endswith(".java"):
                            counts["java_zip_files"] += 1
                            counts["java_zip_bytes"] += member.file_size
            continue
        source(counts, file.suffix, size)
        if file.relative_to(folder).parts[0] in RUNTIME and file.suffix not in SLEIGH:
            counts["runtime_files"] += 1
        if file.suffix in {".jar", ".sla", ".ldefs", ".gdt"}:
            counts["jars" if file.suffix == ".jar" else file.suffix[1:]] += 1
    return dict(area=area, module=folder.name, path=path.as_posix(), version=version,
                **{key: counts[key] for key in COUNTS})


def totals(rows):
    return dict(modules=len(rows), **{k: sum(row[k] for row in rows)
                                     for k in COUNTS})


def subtree(root, path):
    files = [p for p in (root / path).rglob("*") if p.is_file() and not p.is_symlink()]
    return dict(path=path, files=len(files), bytes=sum(p.stat().st_size for p in files))


def inventory(root):
    props = (root / "Ghidra/application.properties").read_text().splitlines()
    app = dict(line.split("=", 1) for line in props if line.startswith("application."))
    version = app["application.version"]
    rows, extras = [], []
    for manifest in sorted(root.rglob("Module.manifest")):
        row = module(root, manifest.parent, version)
        (rows if row["path"].startswith("Ghidra/") else extras).append(row)
    areas = [dict(area=area, **totals([row for row in rows if row["area"] == area]))
             for area in sorted({row["area"] for row in rows})]
    return dict(version=version, release=app["application.release.name"],
                revision=app["application.revision.ghidra"],
                definitions={
                    "scope": "Totals cover directories containing Module.manifest under Ghidra/. Supplemental directories and packaged extension ZIPs are separate. Version is the distribution release.",
                    "files": "Physical regular files, including source archives once. Bytes are logical file sizes. Symlinks excluded.",
                    "runtime_files": "Files under data, lib, os, ghidra_scripts, pypkg and support except -src.zip, .sinc and .slaspec. Includes scripts and resources for all shipped platforms.",
                    "sources": "Loose files and uncompressed members of -src.zip. Java includes loose .java scripts. java_zip_files is the subset in archives. C++ includes .cc .cpp .cxx .hh .hpp .hxx. SLEIGH includes .slaspec .sinc. Source and runtime metrics overlap and must not be added to physical totals.",
                    "subtrees": "Independent whole-directory views, never added to totals. Processors includes Toy/data/build.xml outside the module directories.",
                    "sla": "Compiled .sla files. ldefs counts definition files, not language IDs."
                }, totals=totals(rows), areas=areas, modules=rows, supplemental=extras,
                subtrees=[subtree(root, path) for path in (
                    "Ghidra/Features/Decompiler/src/decompile/cpp", "Ghidra/Processors")],
                extension_archives=sorted(p.name for p in (root / "Extensions/Ghidra").glob("*.zip")))


def render(data):
    # Keep one module per line so changes are easy to review.
    lines = []
    for key, value in data.items():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            encoded = "[\n    " + ",\n    ".join(json.dumps(r, separators=(",", ":")) for r in value) + "\n  ]"
        else:
            encoded = json.dumps(value)
        lines.append(f'  "{key}": {encoded}')
    return "{\n" + ",\n".join(lines) + "\n}\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path("/Applications/ghidra_12.0.3"))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = inventory(args.root)
    text = render(data)
    if args.check:
        if text != OUTPUT.read_text(encoding="utf-8"):
            raise SystemExit("Installed modules differ from the recorded inventory")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(text, encoding="utf-8")
    print(data["version"], data["totals"])
