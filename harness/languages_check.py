"""Check the installed language catalog against independent ElementTree readings."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET


def reference(root):
    rows = {}
    for path in sorted(root.glob("*/data/languages/**/*.ldefs")):
        base = root / path.relative_to(root).parts[0] / "data/languages"
        for node in ET.parse(path).findall("language"):
            if node.get("hidden") in ("true", "1"):
                continue
            a = node.attrib
            if a["id"] in rows:
                raise ValueError(f"duplicate ID in XML: {a['id']}")
            compilers = [dict(c.attrib) for c in node.findall("compiler")]
            rows[a["id"]] = {
                "id": a["id"], "processor": a["processor"], "endian": a["endian"].lower(),
                "instruction_endian": a.get("instructionEndian", a["endian"]).lower(),
                "bits": int(a["size"]), "variant": a["variant"], "version": a["version"],
                "description": node.findtext("description"),
                "deprecated": a.get("deprecated") in ("true", "1"),
                "sla": str(base / a["slafile"]), "pspec": str(base / a["processorspec"]),
                "default_compiler": compilers[0]["id"], "compilers": compilers,
                "aliases": [dict(e.attrib) for e in node.findall("external_name")],
                "truncate_space": [{"space": e.attrib["space"], "size": int(e.attrib["size"])}
                                   for e in node.findall("truncate_space")],
            }
    if not rows:
        raise ValueError(f"no installed languages under {root}")
    return [rows[k] for k in sorted(rows)]


def run(binary, *args, status=0):
    p = subprocess.run([binary, "languages", *args], capture_output=True, timeout=30)
    if p.returncode != status or (status and (p.stdout or not p.stderr)) or (not status and p.stderr):
        raise AssertionError(f"{args}: expected {status}, got {p.returncode}, "
                             f"stdout={p.stdout[:200]!r} stderr={p.stderr[:500]!r}")
    return p.stdout


def compare(binary, root, rows, *flags):
    actual = json.loads(run(binary, root, *flags))
    expected = {"bloodwork_languages": 1, "languages": rows}
    # Python's equality alone treats JSON true and 1 as equal.
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        for got, want in zip(actual["languages"], rows):
            if json.dumps(got, sort_keys=True) != json.dumps(want, sort_keys=True):
                raise AssertionError(f"{root} {flags}: {got!r} != {want!r}")
        raise AssertionError(f"{root} {flags}: schema or row count differs, "
                             f"{len(actual['languages'])} returned vs {len(rows)} expected")


def check_tsv(binary, root):
    # Legacy TSV includes hidden definitions and recognizes only literal "true".
    lines = []
    for path in root.glob("*/data/languages/**/*.ldefs"):
        base = root / path.relative_to(root).parts[0] / "data/languages"
        for node in ET.parse(path).findall("language"):
            a = node.attrib
            status = "deprecated" if a.get("deprecated") == "true" else "current"
            lines.append((a["id"], status, str(base / a["slafile"]), str(base / a["processorspec"])))
    expected = "".join("\t".join(row) + "\n" for row in sorted(lines))
    if run(binary, root) != expected.encode():
        raise AssertionError(f"{root}: four-column languages output changed")


def check(binary, root):
    rows = reference(root)
    compare(binary, root, rows, "--json")
    check_tsv(binary, root)
    groups = {}
    for row in rows:
        groups.setdefault(row["processor"].lower(), []).append(row)
    for key, group in groups.items():
        compare(binary, root, group, "--processor", key.upper())
    print(f"{root}: {len(rows)} IDs, {len(groups)} processor filters, "
          f"{sum(r['deprecated'] for r in rows)} deprecated, "
          f"{sum(len(r['compilers']) for r in rows)} compiler selections, "
          f"{sum(len(r['aliases']) for r in rows)} external names, "
          f"{sum(len(r['truncate_space']) for r in rows)} truncations")


LANG = """<language id="example:BE:24:test" processor="Example" endian="big"
 instructionEndian="little" size="24" variant="test" version="1.01"
 slafile="sample.sla" processorspec="sample.pspec">
 <description>A &amp; B<!-- comment --><![CDATA[<C>]]> &#x3bb; </description>
 <truncate_space space="ram" size="3"/>
 <compiler id="gcc" spec="a.cspec" name="GNU &quot;C&quot;"/>
 <compiler id="default" spec="b.cspec" name="Other"></compiler>
 <external_name tool="gnu" name="one"/>
 <external_name tool="gnu" name="two"/>
</language>"""


def fixture(binary, root):
    rejected = 0
    run(binary, status=2)
    rejected += 1
    run(binary, root, "--json", status=1)
    rejected += 1
    base = root / "module/data/languages"
    folder = base / "old"
    folder.mkdir(parents=True)
    path = folder / "demo.ldefs"

    def put(body):
        path.write_text(f"<language_definitions>{body}</language_definitions>", encoding="utf-8")

    put(LANG.replace('version="1.01"', 'version="2" deprecated="true"'))
    compare(binary, root, reference(root), "--json")
    put(LANG.replace('version="1.01"', 'version="1.01" deprecated="1"') + LANG.replace('<language id="example', '<language hidden="true" id="hidden'))
    check_tsv(binary, root)
    rows = reference(root)
    compare(binary, root, rows, "--processor", "eXaMpLe", "--json")
    compare(binary, root, rows, "--json", "--processor", "Example")
    for flags in [("--processor",), ("--processor", ""), ("--processor", "--json"),
                  ("--processor", "One"), ("--processor", "Exam"), ("--json", "--json"),
                  ("--processor", "Example", "--processor", "Example"), ("--unknown",)]:
        run(binary, root, *flags, status=2)
        rejected += 1
    run(binary, root / "missing", "--json", status=2)
    rejected += 1
    truncation = '<truncate_space space="ram" size="3"/>'
    for bad in ["", LANG + LANG, LANG[:-4], LANG.replace('id="gcc"', 'id="default"'),
                LANG.replace('size="24"', 'size="24" size="16"'),
                LANG.replace('size="24"', 'size="2147483648"'),
                LANG.replace('version="1.01"', 'version="1."'),
                LANG.replace('version="1.01"', 'version="2147483648"'),
                LANG.replace('id="gcc"', 'id=""'),
                LANG.replace(truncation, truncation * 2),
                LANG.replace('size="3"', 'size="0"'),
                LANG.replace('size="24"', 'size="0"'), LANG.replace('size="24"', 'size="-1"'),
                LANG.replace('version="1.01"', 'version="1.2.3"'),
                LANG.replace('version="1.01"', 'version="1.a"'),
                LANG.replace('endian="big"', 'endian="unknown"'),
                LANG.replace('instructionEndian="little"', 'instructionEndian="middle"'),
                LANG.replace('processor="Example"', 'deprecated="maybe" processor="Example"'),
                LANG.replace('processor="Example"', ''), LANG.replace('id="example:BE:24:test"', ''),
                LANG.replace('name="two"', ''), LANG.replace('a.cspec', '../a.cspec'),
                LANG.replace('sample.sla', '/sample.sla'), LANG.replace('sample.pspec', 'x.txt'),
                LANG.replace('<description>', '<description>second</description><description>'),
                LANG.replace('<description>', '<description><fake/>'),
                LANG.replace('</language>', '<truncate_space space="ram" size="1"/></language>'),
                LANG[:LANG.index("<compiler")] + "</language>",
                LANG[:LANG.index("<description>")] + LANG[LANG.index("<truncate_space"):]]:
        put(bad)
        run(binary, root, "--json", status=1)
        rejected += 1
    path.write_text("<!DOCTYPE language_definitions><language_definitions>" + LANG +
                    "</language_definitions>")
    run(binary, root, "--json", status=1)
    rejected += 1
    path.write_bytes(b" " * (4194304 + 1))
    run(binary, root, "--json", status=2)
    rejected += 1
    path.write_text("<wrong/>")
    run(binary, root, "--json", status=1)
    rejected += 1
    put(LANG)
    other = base / "another.ldefs"
    other.symlink_to(path)
    run(binary, root, "--json", status=2)
    rejected += 1
    other.unlink()
    other.write_text("<wrong/>")
    run(binary, root, "--processor", "Example", status=1)
    rejected += 1
    other.write_bytes(path.read_bytes())
    run(binary, root, "--processor", "Example", status=1)
    rejected += 1
    other.unlink()
    deep = base.joinpath(*(["sub"] * 33))
    deep.mkdir(parents=True)
    run(binary, root, "--json", status=1)
    rejected += 1
    print(f"Nested XML, hidden entry, escaping, ordered default and aliases matched, "
          f"{rejected} inputs rejected with empty stdout")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("processors", nargs="+", type=Path)
    args = p.parse_args()
    for root in args.processors:
        check(args.binary, root)
    with TemporaryDirectory() as tmp:
        fixture(args.binary, Path(tmp))


if __name__ == "__main__":
    main()
