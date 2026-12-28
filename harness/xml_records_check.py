"""Check typed function and legacy stack records with Ghidra 12.0.3 and Exsanguinate."""
import argparse
import copy
import json
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from export_xml_ghidra import normalized
from slot import slot

SCRIPTS = Path(__file__).resolve().parent / "xml_records_ghidra"
NOTE = 'café <field> & "note"'
WIDE = "0xfedcba98765432100123456789abcdef"
LOCAL = './/FUNCTION[@NAME="storage_sample"]/STACK_FRAME/STACK_VAR[@NAME="scratch"]'


def native(binary, action, *args, reject=False):
    result = subprocess.run([binary, action, *args], capture_output=True, timeout=30)
    if reject:
        diagnostic = b"DocError.InvalidRecord" if action == "import-xml" else b"invalid Exsanguinate v1 project"
        assert result.returncode != 0 and diagnostic in result.stderr and not result.stdout, result.stderr
    else:
        assert result.returncode == 0, result.stderr.decode(errors="replace")
    return result.stdout


def ghidra(path, project, mode, *args, extra=()):
    # Keep temporary project files, Java logs and Ghidra caches inside the test directory.
    opts = os.environ.get("JAVA_TOOL_OPTIONS", "")
    for setting in ("settingsdir", "cachedir", "tempdir"):
        directory = path.parent / setting
        directory.mkdir(exist_ok=True)
        opts += f' "-Dapplication.{setting}={directory}"'
    env = dict(os.environ, JAVA_TOOL_OPTIONS=opts.strip())
    with slot("ghidra"):
        result = subprocess.run([
            "analyzeHeadless", path.parent, project, "-import", path, "-noanalysis", "-max-cpu", "1",
            "-deleteProject", "-scriptPath", SCRIPTS, *extra, "-postScript", "XmlFunctionRecords.java",
            mode, *args,
        ], env=env, capture_output=True, timeout=180)
    log = (result.stdout + result.stderr).decode(errors="replace")
    marker = "XML_FUNCTIONS_SEEDED" if mode == "seed" else "XML_FUNCTIONS_VERIFIED"
    assert result.returncode == 0 and f"XmlFunctionRecords.java> {marker}" in log, log[-8000:]
    assert "REPORT: Import succeeded" in log, log[-8000:]
    assert not any(line.startswith("ERROR") for line in log.splitlines()), log[-8000:]
    print(f"{project} {marker}", flush=True)


def write_xml(path, root):
    path.write_bytes(b'<?xml version="1.0" encoding="UTF-8"?>\n<?program_dtd version="1"?>\n'
                     + ET.tostring(root, encoding="utf-8"))


def native_roundtrip(binary, xml, sidecar, output, project_path):
    original = json.loads(native(binary, "import-xml", xml, sidecar))
    project_path.write_text(json.dumps(original), encoding="utf-8")
    output.write_bytes(native(binary, "export-xml", project_path, sidecar))
    assert json.loads(native(binary, "import-xml", output, sidecar)) == original
    assert normalized(ET.parse(output).getroot()) == normalized(ET.parse(xml).getroot())
    return original


def check(binary, work):
    sample, source, sidecar = (work / n for n in ("sample.bin", "source.xml", "source.bytes"))
    program = bytearray(64)
    program[:6] = bytes.fromhex("b8 07 00 00 00 c3")
    program[16] = 0xc3
    sample.write_bytes(program)
    ghidra(sample, "Seed", "seed", source, extra=("-loader", "BinaryLoader", "-processor", "x86:LE:32:default"))
    assert sidecar.read_bytes() == program

    ghidra(source, "ModernControl", "verify")
    returned, project_path = work / "returned.xml", work / "project.json"
    project = native_roundtrip(binary, source, sidecar, returned, project_path)
    explicit, signature = project["functions"]
    assert "prototype" not in explicit and signature["prototype"] == "int signature_sample(int input)"
    assert explicit["return_type"] == {"datatype": "ResultCode", "datatype_namespace": "/Fixture", "size": "0x2"}
    assert explicit["ranges"] == [{"start": "0x0", "end": "0x6"}]
    local, argument = explicit["stack_frame"]["children"]
    assert (local["name"], local["stack_ptr_offset"], local["datatype"]) == ("scratch", "-0x8", "Packet")
    assert argument["stack_ptr_offset"] == "0x4" and argument["name"] == "count"
    register, = explicit["register_vars"]
    assert register["name"] == "item" and register["register"] == "ECX"
    assert {"register": "XMM0", "value": WIDE, "start_address": "0x20", "length": "0x4"} in project["register_values"]
    ghidra(returned, "ModernReturned", "verify")

    legacy_root = ET.parse(source).getroot()
    local_xml = legacy_root.find(LOCAL)
    local_xml.set("OFFSET", local_xml.attrib.pop("STACK_PTR_OFFSET"))
    legacy = work / "legacy.xml"
    write_xml(legacy, legacy_root)
    ghidra(legacy, "LegacyControl", "verify")
    legacy_returned = work / "legacy-returned.xml"
    project = native_roundtrip(binary, legacy, sidecar, legacy_returned, project_path)
    local = project["functions"][0]["stack_frame"]["children"][0]
    assert local["offset"] == "-0x8" and "stack_ptr_offset" not in local and local["size"] == "0x4"
    local["name"] = "edited_scratch"
    local["children"][0]["text"] = "edited " + NOTE
    project_path.write_text(json.dumps(project), encoding="utf-8")
    edited = work / "edited.xml"
    edited.write_bytes(native(binary, "export-xml", project_path, sidecar))
    assert json.loads(native(binary, "import-xml", edited, sidecar)) == project
    ghidra(edited, "LegacyEdited", "edited")

    for fields in ({}, {"stack_ptr_offset": "-0x8", "offset": "-0x4", "size": "0x4"},
                   {"offset": "", "size": "0x4"}, {"stack_ptr_offset": ""}, {"offset": "-0x8"}):
        wrong_xml = copy.deepcopy(legacy_root)
        bad_local = wrong_xml.find(LOCAL)
        del bad_local.attrib["OFFSET"]
        del bad_local.attrib["SIZE"]
        bad_local.attrib.update({key.upper(): value for key, value in fields.items()})
        write_xml(legacy, wrong_xml)
        native(binary, "import-xml", legacy, sidecar, reject=True)

        wrong_project = copy.deepcopy(project)
        bad_row = wrong_project["functions"][0]["stack_frame"]["children"][0]
        del bad_row["offset"]
        del bad_row["size"]
        bad_row.update(fields)
        project_path.write_text(json.dumps(wrong_project), encoding="utf-8")
        native(binary, "export-xml", project_path, sidecar, reject=True)

    print(f"Matched 2 functions and {len(project['register_values'])} register ranges. "
          "Verified edited legacy storage and rejected five malformed forms in both directions.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exsanguinate", type=Path)
    binary = parser.parse_args().exsanguinate.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="xml-function-records-") as directory:
        check(binary, Path(directory))
