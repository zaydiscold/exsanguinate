"""Test raw workbench JS alone or emitted pages from SANG PROCESSORS_DIR [--all]."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[1] / "source/apps/sang"
SAMPLES = {
    "AARCH64:LE:64:v8A": "200080d2c0035fd6",
    "x86:LE:64:default": "b801000000c3",
    "RISCV:LE:64:default": "1305100067800000",
    "MIPS:BE:32:default": "2402000103e0000800000000",
    "PowerPC:BE:32:default": "386000014e800020",
    "6502:LE:16:default": "a90160",
    "z80:LE:16:default": "3e01c9",
    "68000:BE:32:default": "70014e75",
    "ARM:LE:32:Cortex": "01207047",
}


def fragment(file, name):
    text = (SOURCE / (file + ".blood")).read_text()
    body = text.split("fn " + name + "(", 1)[1].split("\n}", 1)[0]
    return "".join(json.loads(s) for s in re.findall(r"out\.push_str\((.*)\)", body))


def check_ui(shell, script):
    ids = re.findall(r'id="([^"]+)"', shell) + ["payload"]
    rows = [dict(address=hex(i + 4096), length=1, text="nop", pcode=[]) for i in range(102)]
    rows[0].update(text="literal </script> λ", pcode=["1 register:0:4 const:1:4"])
    rows[-1].update(text="example", pcode_error="unimplemented")
    fixture = dict(language="test", range=dict(address="0x1000", end="0x1066", size=102),
                   instructions=rows, functions=[], context_defaults=["field=0"],
                   instructions_truncated=True, bytes_scanned=102, instruction_decode_failures=2)
    payload = base64.b64encode(json.dumps(fixture).encode()).decode()
    prelude = """
const assert=require('node:assert/strict');
class Element {
  constructor(){this.children=[];this.value='';}
  append(...xs){this.children.push(...xs);}
  replaceChildren(){this.children=[];}
  addEventListener(k,f){this['on'+k]=f;}
  setAttribute(k,v){this[k]=v;}
  focus(){} scrollIntoView(){} remove(){}
}
const elements=Object.fromEntries(IDS.map(id=>[id,new Element()]));
const document=new Element();
document.createElement=()=>new Element();
document.getElementById=id=>elements[id];
elements.payload.textContent=DATA;
""".replace("IDS", json.dumps(ids)).replace("DATA", json.dumps(payload))
    checks = """
assert.equal(el('listing').children.length,100);
assert.ok(el('ops').textContent.includes('register:0:4'));
assert.ok(el('origin').textContent.includes('Decode failures'));
assert.ok(el('origin').textContent.includes('Listing limit'));
assert.ok(el('origin').textContent.includes('P-code unavailable'));
assert.ok(el('defaults').textContent.includes('field=0'));
el('later').onclick();
assert.equal(el('listing').children.length,2);
el('query').value='example';
el('find').onclick();
assert.ok(el('ops').textContent.includes('unimplemented'));
el('query').value='0x1000';
el('find').onclick();
assert.equal(el('listing').children.length,100);
assert.ok(el('listing').children[0].children[1].textContent.includes('λ'));
el('query').value='unknown';
el('find').onclick();
assert.equal(el('match').textContent,'No match');
"""
    subprocess.run(["node"], input=prelude + script + checks, text=True, check=True)


def run(cmd, reject=False):
    result = subprocess.run(cmd, capture_output=True, timeout=45)
    if reject:
        assert result.returncode > 0 and not result.stdout and result.stderr, cmd
    elif result.returncode:
        raise RuntimeError(f"{cmd}: {result.stderr.decode(errors='replace')}")
    return result.stdout.decode()


def listing_rows(lines):
    rows = []
    for line in lines.splitlines():
        if line.startswith(" "):
            rows[-1]["pcode"].append(line[1:])
        else:
            prefix, mnemonic, operands = line.split("|", 2)
            address, length = prefix.split()
            rows.append(dict(address="0x" + address, length=int(length),
                             text=(mnemonic + " " + operands).rstrip(), pcode=[]))
    return rows


def check_binary(args, path, script):
    def page(lang, code, base="4096", defaults=(), reject=False):
        path.write_bytes(code)
        html = run([args.sang, "raw", args.processors, lang, path, base, *defaults], reject)
        if reject:
            return
        assert html.count("<script>") == 1 and "default-src 'none'" in html
        emitted = html.split("<script>", 1)[1].split("</script>", 1)[0]
        assert emitted == script
        digest = base64.b64encode(hashlib.sha256(emitted.encode()).digest()).decode()
        assert f"script-src 'sha256-{digest}'" in html
        payload, = re.findall(r"<div hidden id='payload'>([^<]*)</div>", html)
        obj = json.loads(base64.b64decode(payload, validate=True))
        assert obj["language"] == lang and obj["functions"] == [] and "entry" not in obj
        assert obj["context_defaults"] == list(defaults)
        value = int(base, 0)
        assert obj["range"] == dict(address=hex(value), end=hex(value + len(code)), size=len(code))
        for row in obj["instructions"]:
            assert value <= int(row["address"], 16) <= value + len(code) - row["length"]
            assert row["length"] > 0 and isinstance(row["pcode"], list)
            assert not row.get("pcode_error") or not row["pcode"]
        return obj

    for lang, sample in SAMPLES.items():
        code = bytes.fromhex(sample)
        obj = page(lang, code)
        assert not obj["instructions_truncated"] and not obj["instruction_decode_failures"]
        assert obj["bytes_scanned"] == len(code) and any(row["pcode"] for row in obj["instructions"])
        output = run([args.sang, "listing", args.processors, lang, path, "4096"])
        assert obj["instructions"] == listing_rows(output), lang
        print(lang, len(obj["instructions"]), "rows match listing")

    x86 = "x86:LE:64:default"
    arm = "AARCH64:LE:64:v8A"
    sample = bytes.fromhex(SAMPLES[x86])
    page(x86, sample, "0x20000000000001", ["longMode=1"])
    mode_sample = bytes.fromhex("4889d8")
    assert page(x86, mode_sample)["instructions"][0]["length"] == 3
    assert page(x86, mode_sample, defaults=["longMode=0"])["instructions"][0]["length"] == 1
    partial = page(x86, b"\x90" * 8193)
    assert partial["instructions_truncated"] and partial["bytes_scanned"] == 8192
    tail = page(arm, bytes.fromhex("200080d2c003"))
    assert tail["incomplete_tail"] and len(tail["instructions"]) == 1
    branch = page("MIPS:BE:32:default", bytes.fromhex("03e00008"))
    assert branch["instructions"][0]["pcode_error"] == "incomplete delay slot"
    for defaults in [["unknown_context=1"], ["longMode=2"], ["longMode=1", "longMode=0"], ["bad"]]:
        page(x86, sample, defaults=defaults, reject=True)
    page(x86, b"", reject=True)
    page(x86, bytes(2 * 1024 * 1024 + 1), reject=True)
    page(x86, sample, "0xffffffffffffffff", reject=True)
    page(arm, sample, "1", reject=True)
    page("unknown", sample, reject=True)
    page("6502:LE:16:default", sample, "0xffff", reject=True)
    print("Context, bounds, delay slot and truncation checks passed")
    if args.all:
        ids = [line.split("\t")[0] for line in run([args.sang, "languages", args.processors]).splitlines()]
        assert ids and len(set(ids)) == len(ids)
        count = sum(bool(page(lang, bytes(32), "0")["instructions"]) for lang in ids)
        print(f"{len(ids)} catalog IDs produced pages, {count} decoded at least one zero-pattern instruction")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", nargs="?")
    parser.add_argument("processors", nargs="?")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if bool(args.sang) != bool(args.processors) or (args.all and not args.sang):
        parser.error("supply both SANG and PROCESSORS_DIR for binary checks")
    script = (fragment("raw_page", "raw_setup") + fragment("desk_program", "desk_program")
              + "\n" + fragment("raw_page", "raw_start"))
    check_ui(fragment("raw_page", "raw_shell"), script)
    print("Raw instruction selection, pagination, search and warning checks passed")
    if args.sang:
        with tempfile.TemporaryDirectory() as tmp:
            check_binary(args, Path(tmp) / "sample.bin", script)


if __name__ == "__main__":
    main()
