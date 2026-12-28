"""Compare installed Ghidra archives and synthetic program interchange with Exsanguinate."""

import argparse
import base64
from collections import Counter
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
import db_check
from export_xml_ghidra import GROUPS, normalized
from gzf_annotations import bookmarks, check_program, decode, rows
from slot import slot
import types_check

HERE = Path(__file__).resolve().parent
PURGE_WARNING = "Unsupported operation for language x86:LE:64:default (FunctionPurgeAnalysisCmd)"


def run(command, *, env=None, timeout=45):
    result = subprocess.run(command, env=env, capture_output=True, stdin=subprocess.DEVNULL,
                            timeout=timeout)
    if result.returncode:
        log = (result.stdout + result.stderr).decode(errors="replace")
        raise SystemExit(f"{command[0]} exited {result.returncode}\n{log[-7000:]}")
    return result


def java_env(work):
    env = dict(os.environ)
    if java_home := env.get("JAVA_HOME"):
        tools = Path(java_home).expanduser().resolve() / "bin"
        if not all(os.access(tools / name, os.X_OK) for name in ("java", "javac")):
            raise SystemExit(f"JAVA_HOME must point to a JDK with java and javac: {java_home}")
        env["PATH"] = os.pathsep.join([str(tools), env.get("PATH", os.defpath)])
    for key in ("JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "GHIDRA_JAVA_OPTIONS", "GHIDRA_HEADLESS_JAVA_OPTIONS"):
        env.pop(key, None)
    dirs = {key: work / name for key, name in (
        ("user.home", "home"), ("application.settingsdir", "settings"),
        ("application.cachedir", "cache"), ("application.tempdir", "temp"),
        ("java.io.tmpdir", "temp"),
    )}
    for path in dirs.values():
        path.mkdir(exist_ok=True)
    env["JAVA_TOOL_OPTIONS"] = " ".join(f'"-D{key}={path}"' for key, path in dirs.items())
    return env


def references(ghidra, work, env, archives, program):
    jars = sorted((ghidra / "Framework").glob("*/lib/*.jar"))
    if not jars:
        raise SystemExit(f"No framework JARs found under {ghidra}")
    cp = os.pathsep.join(map(str, [work, *jars]))

    def read(main, marker, inputs):
        result = run(["java", "-Djava.awt.headless=true", "-cp", cp, main, *inputs],
                     env=env, timeout=180)
        found = [json.loads(line[len(marker):]) for line in result.stdout.decode("utf-8").splitlines()
                 if line.startswith(marker)]
        if len(found) != len(inputs):
            raise SystemExit(f"{main} reported {len(found)}/{len(inputs)} inputs")
        return found

    with slot("ghidra"):
        sources = [HERE / "ghidra" / f"{main}.java" for main in ("SangDb", "SangTypes")]
        run(["javac", "-proc:none", "-classpath", cp, "-d", work, *sources], env=env, timeout=90)
        db = read("SangDb", "SANG_DB ", [*archives, program])
        types = read("SangTypes", "SANG_TYPES ", archives)
    return db, types


def compare_archives(binary, ghidra, work, env, program):
    archives = sorted(ghidra.rglob("*.gdt"))
    if not archives:
        raise SystemExit(f"No shipped .gdt archives found under {ghidra}")
    database, types = references(ghidra, work, env, archives, program)
    for path, expected in zip([*archives, program], database, strict=True):
        for command in ("db", "tables"):
            try:
                db_check.compare(command, json.loads(run([binary, "packed", command, path]).stdout),
                                 expected[command])
            except ValueError as error:
                raise SystemExit(f"{path} packed {command}: {error}") from error
    for path, expected in zip(archives, types, strict=True):
        try:
            types_check.compare(json.loads(run([binary, "packed", "types", path]).stdout),
                                expected["rows"])
        except ValueError as error:
            raise SystemExit(f"{path} packed types: {error}") from error

    table_counts = [db_check.table_counts(item["tables"]) for item in database[:-1]]
    gzf_tables = db_check.table_counts(database[-1]["tables"])
    schemas = Counter(item["schema"] for item in types)
    kinds = Counter(row["kind"] for item in types for row in item["rows"])
    print(f"{len(archives)} GDTs matched for packed db, tables and types. "
          f"{sum(map(len, table_counts)):,} main tables, "
          f"{sum(sum(counts.values()) for counts in table_counts):,} table records, "
          f"{kinds['struct']:,} structs and {kinds['union']:,} unions. Schemas {dict(sorted(schemas.items()))}.")
    print(f"Synthetic GZF matched for packed db and tables. "
          f"{len(gzf_tables):,} main tables and {sum(gzf_tables.values()):,} table records.", flush=True)


def headless(launcher, env, work, project, source, scripts, script, marker,
             *args, loader=(), allow_purge_warning=False):
    cmd = [launcher, work, project, "-import", source, *loader, "-noanalysis", "-max-cpu", "1",
           "-deleteProject", "-scriptPath", HERE / scripts, "-postScript", script, *args]
    with slot("ghidra"):
        result = run(cmd, env=env, timeout=180)
    log = (result.stdout + result.stderr).decode(errors="replace")
    errors = [line for line in log.splitlines() if line.startswith("ERROR")
              and not (allow_purge_warning and PURGE_WARNING in line)]
    if errors or f"{script}> {marker}" not in log or "REPORT: Import succeeded" not in log:
        raise SystemExit(f"{project} failed\n{log[-7000:]}")


def check_xml(binary, launcher, version, work, env):
    sample = work / "xml-input.bin"
    xml = work / "source.xml"
    data = xml.with_suffix(".bytes")
    returned = work / "returned.xml"
    project = work / "project.json"
    sample.write_bytes(bytes(32) + b"hello" + bytes(91))
    script = "XmlInterchange.java"
    headless(launcher, env, work, "XmlSeed", sample, "export_xml_ghidra", script, "XML_SEEDED",
             "seed", xml, loader=("-loader", "BinaryLoader", "-processor", "x86:LE:64:default"))
    source = ET.parse(xml).getroot()
    assert source.find("INFO_SOURCE").get("TOOL") == f"Ghidra {version}", "wrong Ghidra XML exporter"
    assert data.read_bytes() == sample.read_bytes(), "Ghidra export changed the byte sidecar"

    headless(launcher, env, work, "XmlControl", xml, "export_xml_ghidra", script, "XML_VERIFIED",
             "verify", allow_purge_warning=True)
    project.write_bytes(run([binary, "import-xml", xml, data]).stdout)
    returned.write_bytes(run([binary, "export-xml", project, data]).stdout)
    assert normalized(ET.parse(returned).getroot()) == normalized(source), "PROGRAM XML records changed"
    restored = json.loads(run([binary, "import-xml", returned, data]).stdout)
    assert restored == json.loads(project.read_bytes()), "PROGRAM JSON changed on reimport"
    headless(launcher, env, work, "XmlReturned", returned, "export_xml_ghidra", script, "XML_VERIFIED",
             "verify", allow_purge_warning=True)
    counts = ", ".join(f"{len(group)} {group.tag}" for group in source if group.tag in GROUPS and len(group))
    print(f"Synthetic PROGRAM XML matched after normalization and both fresh Ghidra imports. {counts}.",
          flush=True)


def seed_gzf(launcher, work, env):
    sample = work / "gzf-input.bin"
    sample.write_bytes(bytes(range(64)))
    packed = work / "annotated.gzf"
    oracle = work / "records.tsv"
    headless(launcher, env, work, "GzfSeed", sample, "gzf_script", "SangGzfAnnotations.java",
             "SANG_GZF_ANNOTATED", packed, oracle,
             loader=("-loader", "BinaryLoader", "-processor", "x86:LE:64:default"))
    return packed, rows(oracle)


def check_gzf(binary, launcher, work, env, packed, oracle):
    original = packed.read_bytes()
    browse = json.loads(run([binary, "program", packed]).stdout)
    imported = json.loads(run([binary, "import-gzf", packed]).stdout)
    for project in (browse, imported):
        check_program(project, oracle)
    provider = oracle["provider"][0][0]
    assert browse["language"] == provider.rsplit(":", 1)[0] and imported["language"] == provider

    edited = copy.deepcopy(imported)
    edited["comments"][0]["text"] = "revised café"
    edited["bookmarks"][0]["description"] = "reviewed"
    project_file = work / "edited.json"
    project_file.write_text(json.dumps(edited), encoding="utf-8")
    returned = work / "edited.gzf"
    run([binary, "export-gzf", packed, project_file, returned])
    assert packed.read_bytes() == original, "export-gzf changed the original"
    assert json.loads(run([binary, "import-gzf", returned]).stdout) == edited

    report = work / "gzf-returned.tsv"
    headless(launcher, env, work, "GzfReturned", returned, "gzf_write_script", "SangGzfWriteCheck.java",
             "GZF_EDITS_READ", report, loader=("-loader", "GzfLoader"))
    reopened = rows(report)
    assert base64.b64decode(reopened["memory"][0][0], validate=True) == bytes(range(64))
    assert sorted((address, kind, decode(text)) for address, kind, text in reopened["comment"]) == sorted(
        (c["address"], c["type"], c["text"]) for c in edited["comments"])
    assert sorted((address, decode(kind), decode(category), decode(description))
                  for address, kind, category, description in reopened["bookmark"]) == bookmarks(edited)
    print(f"Synthetic GZF matched the Java oracle for {len(browse['symbols'])} symbols, "
          f"{len(browse['references']):,} memory references, and the fixture's other checked fields. "
          "Ghidra reopened the native edit with all comments, bookmarks, and 64 initialized bytes intact.",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--ghidra", required=True, type=Path, help="Ghidra module directory inside the release")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without Python optimization so interchange assertions are enabled")
    ghidra = args.ghidra.resolve(strict=True)
    binary = args.binary.resolve(strict=True)
    launcher = ghidra.parent / "support" / "analyzeHeadless"
    if not launcher.is_file():
        parser.error(f"headless launcher missing at {launcher}. Pass the release's Ghidra directory")
    props = dict(line.split("=", 1) for line in (ghidra / "application.properties").read_text().splitlines()
                 if "=" in line and not line.startswith("#"))
    version = props["application.version"]
    with tempfile.TemporaryDirectory(prefix="exsanguinate-current-ghidra-") as directory:
        work = Path(directory)
        env = java_env(work)
        result = run(["java", "-version"], env=env)
        java = (result.stdout + result.stderr).decode("utf-8")
        java_version = next(line for line in java.splitlines() if 'version "' in line)
        print(f"Ghidra {version} at {ghidra}. {java_version}.", flush=True)
        packed, oracle = seed_gzf(launcher, work, env)
        compare_archives(binary, ghidra, work, env, packed)
        check_xml(binary, launcher, version, work, env)
        check_gzf(binary, launcher, work, env, packed, oracle)


if __name__ == "__main__":
    main()
