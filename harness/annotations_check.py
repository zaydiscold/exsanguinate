"""Run python3 harness/annotations_check.py /path/to/sang with Ghidra 12.0.3 on PATH."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def ghidra(path, project, marker, *args):
    command = [
        "analyzeHeadless", str(path.parent), project, "-import", str(path),
        "-noanalysis", "-deleteProject", "-scriptPath", str(Path(__file__).resolve().parent / "ghidra"),
        *args,
    ]
    run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, timeout=120)
    if run.returncode or f"SangAnnotations.java> {marker}" not in run.stdout:
        raise SystemExit(f"Ghidra {project} failed\n{run.stdout[-3000:]}")


def check(sang, work):
    data = work / "data.bin"
    source = work / "source.xml"
    output = work / "output.xml"
    data.write_bytes(bytes(16))
    ghidra(data, "Seed", "SANG_EXPORTED", "-loader", "BinaryLoader", "-processor",
           "x86:LE:64:default", "-postScript", "SangAnnotations.java", "seed", str(source))
    subprocess.run([sang, "annotations", source, output], check=True, timeout=30)
    ghidra(output, "Verify", "SANG_VERIFIED", "-postScript", "SangAnnotations.java", "verify")
    edited = work / "edited.xml"
    subprocess.run([sang, "annotations", source, edited, "comment", "00000001", "pre",
                    "Blood & <edit> café"], check=True, timeout=30)
    marked = work / "marked.xml"
    renamed = work / "renamed.xml"
    subprocess.run([sang, "annotations", edited, marked, "bookmark", "00000005", "one & two",
                    "check <this> & café"], check=True, timeout=30)
    subprocess.run([sang, "annotations", marked, renamed, "label", "00000006", "label_A&B",
                    "renamed_C&D"], check=True, timeout=30)
    ghidra(renamed, "Edited", "SANG_VERIFIED", "-postScript", "SangAnnotations.java", "edited")
    print("Ghidra round trip and three edits passed for 5 comments, 1 bookmark and 1 global label")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang")
    with tempfile.TemporaryDirectory(prefix="sang-annotations-") as directory:
        check(parser.parse_args().sang, Path(directory))
