"""Verify typed function edits on a synthetic PROGRAM XML project."""

import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
from slot import slot  # noqa: E402


FIXTURE = """<?xml version="1.0" encoding="UTF-8"?>
<?program_dtd version="1"?>
<PROGRAM NAME="Prototype fixture" EXE_FORMAT="ELF64" IMAGE_BASE="00400000">
  <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:gcc" ENDIAN="little"/>
  <DATATYPES>
    <TYPE_DEF NAME="fixture_word" NAMESPACE="/" DATATYPE="int" DATATYPE_NAMESPACE="/"/>
  </DATATYPES>
  <MEMORY_MAP>
    <MEMORY_SECTION NAME=".text" START_ADDR="00400000" LENGTH="0x40" PERMISSIONS="rx"/>
    <MEMORY_SECTION NAME=".data" START_ADDR="00401000" LENGTH="0x4" PERMISSIONS="rw">
      <MEMORY_CONTENTS FILE_NAME="fixture.bytes" FILE_OFFSET="0x0"/>
    </MEMORY_SECTION>
  </MEMORY_MAP>
  <COMMENTS><COMMENT ADDRESS="00401000" TYPE="pre">data comment</COMMENT></COMMENTS>
  <BOOKMARKS>
    <BOOKMARK ADDRESS="00401000" TYPE="Note" CATEGORY="fixture" DESCRIPTION="unchanged"/>
  </BOOKMARKS>
  <SYMBOL_TABLE>
    <SYMBOL ADDRESS="00400000" NAME="inspect_me" NAMESPACE="left"
            TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>
    <SYMBOL ADDRESS="00400020" NAME="inspect_me" NAMESPACE="right"
            TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>
  </SYMBOL_TABLE>
  <FUNCTIONS>
    <FUNCTION ENTRY_POINT="00400000" NAME="left::inspect_me">
      <RETURN_TYPE DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="4"/>
      <ADDRESS_RANGE START="00400000" END="00400002"/>
      <ADDRESS_RANGE START="00400010" END="00400010"/>
      <REGULAR_CMT>keep this comment</REGULAR_CMT>
      <REPEATABLE_CMT>keep this too</REPEATABLE_CMT>
      <TYPEINFO_CMT>int inspect_me(short before)</TYPEINFO_CMT>
      <STACK_FRAME LOCAL_VAR_SIZE="0x10" PARAM_OFFSET="0x8" RETURN_ADDR_SIZE="0x0" BYTES_PURGED="0x0">
        <STACK_VAR NAME="slot" STACK_PTR_OFFSET="0xfffffff0" DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="4">
          <REGULAR_CMT>keep this local</REGULAR_CMT>
        </STACK_VAR>
        <STACK_VAR NAME="stack_arg" OFFSET="0x8" DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="4"/>
      </STACK_FRAME>
      <REGISTER_VAR NAME="before" REGISTER="DI" DATATYPE="short" DATATYPE_NAMESPACE="/" SIZE="2"/>
    </FUNCTION>
    <FUNCTION ENTRY_POINT="00400020" NAME="right::inspect_me">
      <RETURN_TYPE DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="4"/>
      <ADDRESS_RANGE START="00400020" END="00400022"/>
      <TYPEINFO_CMT>int inspect_me(short other)</TYPEINFO_CMT>
    </FUNCTION>
  </FUNCTIONS>
  <MARKUP><MEMORY_REFERENCE ADDRESS="00400000" TO_ADDRESS="00401000"/></MARKUP>
</PROGRAM>
"""

ADDRESS = "0x400000"
SIGNATURE = "unsigned long long *inspect_me(unsigned int count, char label[4], ...);"
PROTOTYPE = "unsigned long long * inspect_me(unsigned int count, char * label, ...)"


def invoke(binary, *args, error=None):
    proc = subprocess.run([binary, *args], capture_output=True, timeout=30)
    diagnostic = proc.stderr.decode(errors="replace")
    if error:
        assert proc.returncode == 1 and not proc.stdout and error in diagnostic, (
            args, proc.returncode, proc.stdout, diagnostic)
    else:
        assert proc.returncode == 0 and not diagnostic, (args, proc.returncode, diagnostic)
    return proc.stdout


def inspect(binary, project, address=ADDRESS, **kwargs):
    result = invoke(binary, "prototype", "inspect", project, address, **kwargs)
    return json.loads(result) if result else None


def apply(binary, project, token, signature=SIGNATURE, address=ADDRESS, **kwargs):
    return invoke(binary, "prototype", "apply", project, address, "--expect", token,
                  "--signature", signature, **kwargs)


def write_project(path, project):
    path.write_text(json.dumps(project, ensure_ascii=False), encoding="utf-8")


def check_rejections(binary, root, project, token):
    sibling = root / "alternate.json"
    untouched = project.read_bytes()
    original = json.loads(untouched)

    inspect(binary, project, "0x400001", error="FunctionNotFound")
    inspect(binary, project, "400000", error="InvalidAddress")
    apply(binary, project, token, address="0x400020", error="StaleInspection")
    apply(binary, project, token, "int renamed(int arg)", error="NameMismatch")
    apply(binary, project, token, "int inspect_me()", error="UnsupportedDeclaration")
    apply(binary, project, token, "int inspect_me(int arg); int extra(void);", error="UnsupportedSignature")
    apply(binary, project, token, "struct unknown *inspect_me(void)", error="UnsupportedSignature")

    for declaration in (
        "int inspect_me(const char *text)",
        "volatile int *inspect_me(void)",
        "int inspect_me(int * const value)",
    ):
        apply(binary, project, token, declaration, error="UnsupportedSignature")
    named = json.loads(apply(binary, project, token, "int inspect_me(int constant)"))
    assert named["functions"][0]["prototype"] == "int inspect_me(int constant)"

    changed = copy.deepcopy(original)
    changed["comments"][0]["text"] = "updated after inspection"
    write_project(sibling, changed)
    apply(binary, sibling, token, error="StaleInspection")

    changed = copy.deepcopy(original)
    changed["functions"][1]["address"] = "0x00400000"
    write_project(sibling, changed)
    inspect(binary, sibling, error="AmbiguousFunction")
    apply(binary, sibling, token, error="AmbiguousFunction")

    changed = copy.deepcopy(original)
    changed["functions"][0]["import"] = True
    write_project(sibling, changed)
    inspect(binary, sibling, error="ExternalFunction")

    changed = copy.deepcopy(original)
    del changed["functions"][0]["stack_frame"]["param_offset"]
    write_project(sibling, changed)
    apply(binary, sibling, inspect(binary, sibling)["expect"], error="InvalidStackFrame")

    changed = copy.deepcopy(original)
    changed["data_types"][0]["name"] = "uint"
    write_project(sibling, changed)
    apply(binary, sibling, inspect(binary, sibling)["expect"], "int inspect_me(unsigned int arg)",
          error="AmbiguousDatatype")

    assert project.read_bytes() == untouched


def check_abi(binary, project, work):
    ilp32_xml = work / "ilp32.xml"
    ilp32_xml.write_text(FIXTURE.replace("ELF64", "ELF32").replace(
        "x86:LE:64:default:gcc", "x86:LE:32:default:gcc"), encoding="utf-8")
    ilp32 = work / "ilp32.json"
    ilp32.write_bytes(invoke(binary, "import-xml", ilp32_xml, work / "fixture.bytes"))
    signature = "long *inspect_me(void)"
    for path, size, datatype in ((project, "8", "longlong *"), (ilp32, "4", "long *")):
        token = inspect(binary, path)["expect"]
        function = json.loads(apply(binary, path, token, signature))["functions"][0]
        assert function["prototype"] == "long * inspect_me(void)"
        assert function["return_type"] == {"datatype": datatype, "datatype_namespace": "/", "size": size}


def ghidra_check(work, source, exported):
    scripts = Path(__file__).resolve().with_name("prototype_edit_script")
    for label, xml in (("before", source), ("after", exported)):
        with slot("ghidra"):
            proc = subprocess.run([
                "analyzeHeadless", work, f"prototype-{label}", "-import", xml, "-noanalysis",
                "-max-cpu", "1", "-deleteProject", "-scriptPath", scripts,
                "-postScript", "PrototypeEditCheck.java", label,
            ], capture_output=True, timeout=180)
        log = (proc.stdout + proc.stderr).decode(errors="replace")
        assert proc.returncode == 0 and "REPORT: Import succeeded" in log, log
        errors = [line for line in log.splitlines() if line.startswith("ERROR") and
                  "Unsupported operation for language x86:LE:64:default (FunctionPurgeAnalysisCmd)" not in line]
        assert not errors, log
        assert "Unable to parse function definition:" not in log, log
        assert "Failed to update function " not in log, log
        marker = f"PROTOTYPE_EDIT_OK {label}"
        verified = [line for line in log.splitlines() if marker in line]
        assert len(verified) == 1, log
        print(verified[0], flush=True)


def check(binary, work, ghidra):
    source = work / "fixture.xml"
    sidecar = work / "fixture.bytes"
    project = work / "fixture.json"
    edited = work / "edited.json"
    exported = work / "edited.xml"
    source.write_text(FIXTURE, encoding="utf-8")
    bytes_before = b"\x11\x22\x33\x44"
    sidecar.write_bytes(bytes_before)
    project.write_bytes(invoke(binary, "import-xml", source, sidecar))

    original = json.loads(project.read_bytes())
    inspection = inspect(binary, project, "0X00400000")
    assert inspection["address"] == ADDRESS and inspection["function"] == original["functions"][0]
    assert inspect(binary, project)["expect"] == inspection["expect"]
    assert inspect(binary, project, "0x400020")["expect"] != inspection["expect"]

    edited.write_bytes(apply(binary, project, inspection["expect"]))
    changed = json.loads(edited.read_bytes())
    expected = copy.deepcopy(original)
    function = expected["functions"][0]
    function["prototype"] = PROTOTYPE
    function["return_type"] = {
        "datatype": "ulonglong *", "datatype_namespace": "/", "size": "8",
    }
    del function["register_vars"]
    del function["stack_frame"]["bytes_purged"]
    del function["stack_frame"]["children"][1]
    assert changed == expected, (changed["functions"][0], function)
    assert json.loads(project.read_bytes()) == original
    apply(binary, edited, inspection["expect"], error="StaleInspection")

    exported.write_bytes(invoke(binary, "export-xml", edited, sidecar))
    result = ET.parse(exported)
    exported_function = result.find("./FUNCTIONS/FUNCTION")
    assert exported_function.get("NAME") == "left::inspect_me"
    assert exported_function.findtext("TYPEINFO_CMT") == PROTOTYPE
    assert exported_function.find("RETURN_TYPE").get("DATATYPE") == "ulonglong *"
    assert json.loads(invoke(binary, "import-xml", exported, sidecar)) == expected
    assert sidecar.read_bytes() == bytes_before

    check_rejections(binary, work, project, inspection["expect"])
    check_abi(binary, project, work)
    print("Prototype inspect/apply, XML round trip, preservation and rejections passed.", flush=True)
    if ghidra:
        ghidra_check(work, source, exported)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exsanguinate", type=Path)
    parser.add_argument("--ghidra", action="store_true", help="verify both XML files with analyzeHeadless on PATH")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="prototype-edit-") as directory:
        check(args.exsanguinate.resolve(strict=True), Path(directory), args.ghidra)
