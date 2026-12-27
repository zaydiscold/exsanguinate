"""Exercise the native transaction and reopen its output in the bundled workbench."""
import argparse
import base64
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def action(op, address="0x10", **fields):
    return dict(op=op, address=address, **fields)


def fixture():
    return dict(
        bloodwork_project=1,
        format="Synthetic",
        entry="0x10",
        strings=[],
        functions=[
            {"address": "0x10", "name": "FUN_10", "readable": "initial signature", "import": False,
             "blocks": [], "references": [], "opaque": {"origin": ["fixture"]}},
            {"address": "0x20", "name": "external", "import": True},
        ],
        comments=[
            dict(address="0x0010", type="EOL", text="before", vendor={"id": 1}),
            dict(address="0x10", type="PRE", text="preserve"),
        ],
        labels=[dict(address="0x10", name="imported", namespace="Outer", primary=True)],
        opaque={"list": [1, None, {"comment": "before"}]},
    )


class Cli:
    def __init__(self, binary, root):
        self.binary = binary
        self.project = root / "project.json"
        self.script = root / "script.json"

    def run(self, *args, status=0, diagnostic=None):
        result = subprocess.run([self.binary, *args], capture_output=True, timeout=30)
        assert result.returncode == status, (args, result.returncode, result.stderr)
        if status:
            assert not result.stdout and result.stderr, (args, result)
            if diagnostic is not None:
                fragments = (diagnostic,) if isinstance(diagnostic, bytes) else diagnostic
                assert all(fragment in result.stderr for fragment in fragments), (diagnostic, result.stderr)
        else:
            assert not result.stderr, (args, result.stderr)
        return result.stdout

    def apply(self, source, manifest, **options):
        self.project.write_bytes(source)
        data = manifest if isinstance(manifest, bytes) else encode(manifest)
        self.script.write_bytes(data)
        before = set(self.project.parent.iterdir())
        result = self.run("script", self.project, self.script, **options)
        assert self.project.read_bytes() == source
        assert self.script.read_bytes() == data
        assert set(self.project.parent.iterdir()) == before
        return result


def manifest(*operations, source=None):
    job = dict(version=1, operations=operations)
    if source is not None:
        job["project_sha256"] = sha256(source).hexdigest()
    return job


def workbench(cli, project, expected):
    path = cli.project.parent / "edited.json"
    path.write_bytes(project)
    html = cli.run("workbench", path).decode()
    match = re.search(r"<div hidden id='payload'>([^<]+)</div><script>([\s\S]+)</script>", html)
    assert match
    payload, script = match.groups()
    assert base64.b64decode(payload) == project
    ids = re.findall(r"""\bid=['"]([^'"]+)['"]""", html[:match.start()]) + ["payload"]
    prelude = """
const assert=require('node:assert/strict');
class Element {
  constructor(tag){this.tag=tag;this.style={};this.value='';this.children=[];}
  set textContent(value){this.text=value;this.children=[];}
  get textContent(){return this.text||'';}
  append(...nodes){this.children.push(...nodes);}
  appendChild(node){this.append(node);}
  replaceChildren(){this.children=[];}
  addEventListener(name,fn){this['on'+name]=fn;}
  setAttribute(name,value){this[name]=value;}
  querySelector(){return null;}
  getContext(){return new Proxy({},{get:()=>()=>{}});}
  focus(){} scrollIntoView(){} remove(){}
}
const document=new Element('document');
document.createElement=tag=>new Element(tag);
document.getElementById=id=>elements[id];
"""
    setup = f"const elements=Object.fromEntries({json.dumps(ids)}.map(id=>[id,new Element('div')]));\n"
    setup += f"elements.payload.textContent={json.dumps(payload)};\n"
    checks = """
assert.equal(current,0);
assert.equal(edits.get('0x10').name,'review_final');
assert.equal(edits.get('0x10').label,'label_final');
assert.equal(edits.get('0x10').comment,'Line 1 — α\\nLine 2 <&> 👋');
assert.equal(edits.get('0x20').bookmark,true);
assert.ok(recordsAt.get('0x10').some(s=>s.includes('needs review')));
assert.equal(importedNames.get('0x10'),'imported');
assert.equal(dirty(),false);
"""
    checks += "assert.deepEqual(exportProject()," + json.dumps(expected) + ");\n"
    result = subprocess.run(["node", "-"], input=(prelude + setup + script + "\n" + checks).encode(),
                            capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr.decode()
    print("Workbench startup reopened staged names, labels, comments and bookmarks and re-exported the project")


def roundtrip(cli, project):
    source = encode(project)
    note = "Line 1 — α\nLine 2 <&> 👋"
    bookmark = dict(type="Note", category="Review", description="initial")
    updated = dict(bookmark, description="needs review")
    checkbox = dict(type="Note", category="Exsanguinate", description="")
    operations = [
        action("assert_function", name="FUN_10"),
        action("rename_function", "0x0010", **{"from": "FUN_10", "name": "review_first"}),
        action("rename_function", **{"from": "review_first", "name": "review_final"}),
        action("assert_function", name="review_final"),
        action("set_label", name="label_first"),
        action("set_label", "0x0010", name="label_final"),
        action("assert_label", name="label_final"),
        action("assert_comment", type="end-of-line", text="before"),
        action("set_comment", type="EOL", text=note),
        action("assert_comment", type="end-of-line", text=note),
        action("set_comment", "0x20", type="EOL", text="new comment"),
        action("set_bookmark", **bookmark),
        action("set_bookmark", "0x0010", **updated),
        action("assert_bookmark", **updated),
        action("set_bookmark", "0x20", **checkbox),
        action("assert_bookmark", "0x20", **checkbox),
    ]
    job = manifest(*operations, source=source)
    result = cli.apply(source, job)
    assert result == cli.apply(source, job)
    expected = deepcopy(project)
    function = expected["functions"][0]
    function.update(original_name=function["name"], original_readable=function.pop("readable"), name="review_final")
    expected["labels"].append(dict(address="0x10", type="global", namespace="Exsanguinate",
                                   source="USER_DEFINED", primary=False, exsanguinate_label=True, name="label_final"))
    expected["comments"][0]["text"] = note
    expected["comments"].append(dict(address="0x20", type="end-of-line", text="new comment"))
    expected["bookmarks"] = [dict(address="0x10", **updated), dict(address="0x20", **checkbox)]
    assert json.loads(result) == expected
    workbench(cli, result, expected)

    cli.apply(result, job, status=1, diagnostic=b"StaleProject")
    for op in [
        action("assert_function", name="review_final"),
        action("rename_function", **{"from": "review_final", "name": "review_final"}),
        action("set_label", name="label_final"),
        action("set_comment", type="EOL", text=note),
        action("set_bookmark", **updated),
    ]:
        assert cli.apply(result, manifest(op)) == result
    assert cli.apply(source + b" \n", manifest()) == source + b" \n"
    cli.apply(source + b" \n", job, status=1, diagnostic=b"StaleProject")
    return operations[1]


def failures(cli, source, rename):
    for args in [(), (cli.project,), (cli.project, cli.script, "extra")]:
        cli.run("script", *args, status=2, diagnostic=b"usage:")
    missing = cli.project.parent / "absent"
    cli.run("script", missing, cli.script, status=2)
    cli.run("script", cli.project, missing, status=2)
    invalid_manifests = [
        b'{"version":1,"operations":[], "versi\\u006fn":1}',
        b'{"version":1,"operations":[]} []',
        b'{"version":1,"operations":[null]}',
        b'{"version":1,"operations":[{"op":"assert_label","op":"set_label","address":"0x10","name":"x"}]}',
        b'{"version":1,"operations":[{"op":"set_label","address":"0x10","name":"\\ud800"}]}',
        b'{"version":1,"operations":[{"op":"set_label","address":"0x10","name":"\xff"}]}',
        dict(version=2, operations=[]),
        dict(version=1, operations={}),
        dict(version=1, operations=[], extra=True),
        dict(version=1, operations=[], project_sha256="F" * 64),
        dict(version=1, operations=[rename] * 65),
    ]
    for invalid in invalid_manifests:
        cli.apply(source, invalid, status=1)

    failing_actions = [
        (action("run", command="ignored"), b"InvalidOperation"),
        (action("set_label", name="x", extra="ignored"), b"InvalidOperation"),
        (action("set_label"), b"InvalidOperation"),
        *((action("set_label", at, name="x"), b"InvalidAddress")
          for at in ["0x", "0x+1", "0x1_0", "0x10000000000000000", "ram:10", "0X10"]),
        (action("set_label", name="\x00"), b"InvalidText"),
        (action("set_label", name="é" * 513), b"InvalidText"),
        (action("set_comment", type="EOL", text="a" * 4097), b"InvalidText"),
        (action("set_bookmark", type="Note", category="x", description="\ufffe"), b"InvalidText"),
        (action("assert_label", name="imported"), b"AssertionFailed"),
        (action("assert_comment", type="EOL", text="stale"), b"AssertionFailed"),
        (action("assert_bookmark", type="Note", category="nope", description=""), b"AssertionFailed"),
        (action("assert_function", name="FUN_10"), b"AssertionFailed"),
        (action("rename_function", **{"from": "FUN_10", "name": "wrong"}), b"StaleFunctionName"),
        (action("rename_function", "0x30", **{"from": "missing", "name": "wrong"}), b"MissingFunction"),
    ]
    for bad, diagnostic in failing_actions:
        cli.apply(source, manifest(rename, bad), status=1, diagnostic=(b"operation 2", diagnostic))

    for original in [
        b'{}', b'{',
        source.replace(b'"bloodwork_project":1', b'"bloodwork_project":2'),
        source.replace(b'"name":"FUN_10"', b'"name":"FUN_10","n\\u0061me":"shadow"'),
        source[:-1] + b',"comm\\u0065nts":[]}',
    ]:
        cli.apply(original, manifest(), status=1)
    ambiguous = json.loads(source)
    ambiguous["comments"].append(dict(address="0x10", type="end-of-line", text="other"))
    cli.apply(encode(ambiguous), manifest(rename, action("set_comment", type="EOL", text="ambiguous")),
              status=1, diagnostic=b"AmbiguousTarget")
    ambiguous["bookmarks"] = [dict(address="0x0010", type="Note", category="a"),
                              dict(address="0x10", type="Note", category="a", description="b")]
    cli.apply(encode(ambiguous), manifest(rename, action("assert_bookmark", type="Note", category="a", description="b")),
              status=1, diagnostic=b"AmbiguousTarget")

    assert cli.apply(source, manifest(*[action("assert_function", name="FUN_10")] * 64)) == source
    boundary = encode(manifest()).ljust(512 << 10)
    assert cli.apply(source, boundary) == source
    cli.apply(source, boundary + b" ", status=2)
    cli.apply(source.ljust((16 << 20) + 1), manifest(), status=2)
    prefix = source[:-1] + b',"padding":"'
    limit = prefix + b"x" * ((16 << 20) - len(prefix) - 2) + b'"}'
    assert cli.apply(limit, manifest()) == limit
    cli.apply(limit, manifest(action("set_label", name="large")), status=1, diagnostic=b"TooLarge")
    print("CLI errors, stale guards, ambiguity, rollback and input/output bounds passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    project = fixture()
    with tempfile.TemporaryDirectory() as directory:
        cli = Cli(args.binary.resolve(strict=True), Path(directory))
        rename = roundtrip(cli, project)
        failures(cli, encode(project), rename)
        source = encode(project).replace(b'"opaque":{"list"', b'"big":1.00e+400,"opaque":{"list"')
        result = cli.apply(source, manifest(rename))
        assert b'"big":1.00e+400' in result
        assert json.loads(result)["opaque"] == project["opaque"]
        print("Opaque project data and numeric lexemes survived an edit")


if __name__ == "__main__":
    main()
