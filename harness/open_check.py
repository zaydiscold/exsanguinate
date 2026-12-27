"""Check `exsanguinate open` with small local AArch64 or x86-64 fixtures."""

import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys


LANGUAGES = {"aarch64": "AARCH64:LE:64:v8A", "x86-64": "x86:LE:64:default"}
PROJECT_FIELDS = {"bloodwork_project", "format", "processor", "entry", "regions", "functions", "strings"}
PAYLOAD = re.compile(rb"<div hidden id='payload'>([^<]*)</div>")


def run(command, *, reject=False):
    result = subprocess.run(command, capture_output=True, timeout=60)
    status = result.returncode
    diagnostic = result.stderr.decode("utf-8", errors="replace").strip()
    if reject:
        if status <= 0 or result.stdout or not diagnostic:
            raise ValueError(f"{command!r} should fail with a diagnostic and no stdout (status {status})")
    elif status:
        raise ValueError(f"{command!r} exited with status {status}: {diagnostic}")
    return result.stdout


def address(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value):
        raise ValueError(f"invalid address {value!r}")
    return int(value, 16)


def check_sample(sang, processors, sample):
    html = run([sang, "open", sample, processors])
    payloads = PAYLOAD.findall(html)
    if len(payloads) != 1:
        raise ValueError(f"expected one embedded project payload, got {len(payloads)}")
    project = json.loads(base64.b64decode(payloads[0], validate=True))
    analysis = json.loads(run([sang, "analyze", sample]))
    if not isinstance(project, dict) or not isinstance(analysis, dict):
        raise ValueError("expected JSON objects for the embedded project and analyze output")
    missing = PROJECT_FIELDS - analysis.keys()
    if missing:
        raise ValueError(f"analyze is missing fields: {', '.join(sorted(missing))}")
    saved = json.loads(run([sang, "snapshot", sample, processors]))
    if saved != project:
        raise ValueError("snapshot and workbench project diverged")
    raw = Path(sample).read_bytes()
    functions = []
    for item in saved['functions']:
        item = dict(item)
        if not item['import']:
            start, end = int(item['address'], 16), int(item['end'], 16)
            segment = next(r for r in saved['regions'] if r['code'] and
                           0 <= start - int(r['address'], 16) < r['size'])
            off = segment['file_offset'] + start - int(segment['address'], 16)
            if bytes.fromhex(item.pop('bytes')) != raw[off:off + end - start]:
                raise ValueError('saved function bytes differ from input')
        functions.append(item)
    project['functions'] = functions
    changed = [key for key, value in analysis.items() if key not in project or project[key] != value]
    if changed:
        raise ValueError(f"embedded project differs from analyze in: {', '.join(sorted(changed))}")

    language = LANGUAGES.get(analysis["processor"])
    if language is None or project.get("language") != language:
        raise ValueError(f"unexpected language {project.get('language')!r} for {analysis['processor']!r}")
    if project.get("instructions_truncated") is not False:
        raise ValueError("expected instructions_truncated=false for a small fixture")

    instructions = project.get("instructions")
    if not isinstance(instructions, list) or not instructions:
        raise ValueError("expected a nonempty instructions array")
    lengths = range(4, 5) if language == LANGUAGES["aarch64"] else range(1, 16)
    starts = set()
    for index, row in enumerate(instructions):
        if not isinstance(row, dict) or not {"address", "length", "text", "pcode"} <= row.keys():
            raise ValueError(f"instruction {index} is missing listing fields")
        start = address(row["address"])
        length = row["length"]
        if type(length) is not int or length not in lengths:
            raise ValueError(f"invalid instruction length {length!r} at {start:#x}")
        if not isinstance(row["text"], str) or not row["text"].strip():
            raise ValueError(f"expected instruction text at {start:#x}")
        if not isinstance(row["pcode"], list) or not all(isinstance(op, str) for op in row["pcode"]):
            raise ValueError(f"expected a p-code string array at {start:#x}")
        if start in starts:
            raise ValueError(f"duplicate instruction address {start:#x}")
        starts.add(start)

    functions = {address(function["address"]) for function in analysis["functions"] if not function["import"]}
    if not functions:
        raise ValueError("fixture must have at least one non-import function")
    uncovered = sorted(functions - starts)
    if uncovered:
        examples = ", ".join(hex(start) for start in uncovered[:8])
        raise ValueError(f"listing misses {len(uncovered)} non-import function starts: {examples}")
    print(f"{sample}: {language}, {len(starts)} instructions covering {len(functions)} function starts")


def main():
    parser = argparse.ArgumentParser(description=__doc__, usage="%(prog)s SANG PROCESSORS_DIR SAMPLE [SAMPLE ...]")
    parser.add_argument("sang")
    parser.add_argument("processors_dir")
    parser.add_argument("samples", nargs="+")
    args = parser.parse_args()
    for sample in args.samples:
        try:
            if not Path(sample).is_file():
                raise ValueError("expected a local fixture file")
            check_sample(args.sang, args.processors_dir, sample)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
            sys.exit(f"{sample}: {error}")

    try:
        run([args.sang, "open"], reject=True)
        run([args.sang, "open", args.processors_dir, args.processors_dir], reject=True)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
    print("open rejected missing arguments and a directory input")


if __name__ == "__main__":
    main()
