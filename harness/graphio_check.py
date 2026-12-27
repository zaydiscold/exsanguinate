"""Check both export-graph formats via NetworkX, pydot and optional installed Ghidra/Graphviz."""
import argparse
from collections import Counter
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

import networkx as nx
import pydot

HERE = Path(__file__).resolve().parent


def run(*cmd, cwd=None, data=None):
    return subprocess.check_output(cmd, timeout=60, cwd=cwd, input=data)


def dot_graph(data):
    # All native DOT values and the sample's Ghidra labels use quoted strings.
    (d,) = pydot.graph_from_dot_data(data.decode())
    assert d.get_type() == "digraph"

    def attrs(item):
        return {k: json.loads(v) for k, v in item.get_attributes().items()}

    nodes = {json.loads(n.get_name()): attrs(n) for n in d.get_nodes() if n.get_name() != "graph"}
    for a in nodes.values():
        a["Name"] = a.pop("label")
    edges = []
    for e in d.get_edges():
        a = attrs(e)
        if "label" in a:
            assert a.pop("label") == a["EdgeType"]
        edges.append((json.loads(e.get_source()), json.loads(e.get_destination()), a.pop("id", None), a))
    return nodes, edges, d


def normalized(nodes, edges):
    v = {k: (d["Name"], d["VertexType"], d["address"], d.get("end"), d.get("entry"))
         for k, d in nodes.items()}
    e = Counter((u, v, d["EdgeType"], d.get("at"), d["to"], d.get("successor_index"))
                for u, v, _, d in edges)
    return v, e


def compare_pair(binary, project, query, dot, stem=None):
    def export(fmt):
        cmd = [binary, "export-graph", project, fmt, *query]
        data = run(*cmd)
        assert data == run(*cmd), "unstable output"
        return data

    xml, raw_dot = export("graphml"), export("dot")
    if stem:
        (project.parent / (stem + ".graphml")).write_bytes(xml)
    if dot:
        result = json.loads(run(dot, "-Tdot_json", data=raw_dot))
        assert result["directed"] and not result["strict"]
    g = nx.read_graphml(io.BytesIO(xml), force_multigraph=True)
    assert g.is_directed() and g.graph["ProjectSHA256"] == sha256(project.read_bytes()).hexdigest()
    nodes, edges, d = dot_graph(raw_dot)
    assert nodes == dict(g.nodes(data=True))
    assert sorted(edges) == sorted(g.edges(data=True, keys=True))
    defaults = {k: json.loads(v) for k, v in d.get_graph_defaults()[0].items()}
    assert defaults == {k: v for k, v in g.graph.items() if k not in ("node_default", "edge_default")}
    if dot:
        assert len(result.get("objects", [])) == len(nodes) and len(result.get("edges", [])) == len(edges)
    tree = ET.fromstring(xml)
    ids = [v.attrib["id"] for v in tree.iter() if "id" in v.attrib]
    assert len(ids) == len(set(ids))
    assert all(k.attrib["attr.type"] == "string" for k in tree.findall("{*}key"))
    return g


def ghidra_check(home, work, graphs):
    jars = sorted((home / "Framework").glob("*/lib/*.jar"))
    cp = os.pathsep.join(map(str, [work, *jars, home / "Features/GraphServices/lib/GraphServices.jar"]))
    queue = [sys.executable, "-I", HERE / "slot.py", "ghidra", "--"]
    run(*queue, "javac", "-proc:none", "-classpath", cp, "-d", work, HERE / "graphio_reference.java")
    run(*queue, "java", "-Djava.awt.headless=true", f"-Djava.io.tmpdir={work}", "-cp", cp,
        "GraphioReference", cwd=work)
    for stem, g in graphs.items():
        ref = nx.read_graphml(work / (stem + ".ref.graphml"), force_multigraph=True)
        nodes, edges, _ = dot_graph((work / (stem + ".ref.dot")).read_bytes())
        expected = normalized(dict(ref.nodes(data=True)), ref.edges(data=True, keys=True))
        assert normalized(nodes, edges) == expected
        assert normalized(dict(g.nodes(data=True)), g.edges(data=True, keys=True)) == expected, stem
    print(f"Ghidra GraphML and DOT matched for {len(graphs)} graphs, JGraphT schema imports passed")


def sample_check(args, work):
    sample = work / "demo"
    run("cc", "-O0", "-fno-inline", HERE / "samples/demo.c", "-o", sample)
    path = work / "sample.json"
    path.write_bytes(run(args.binary, "analyze", sample))
    functions = json.loads(path.read_bytes())["functions"]
    entries = {f["address"] for f in functions}
    graphs = {"program": compare_pair(args.binary, path, [], args.dot, "program")}
    g = graphs["program"]
    assert len(g) == len(entries) and len(entries) >= 3
    refs = [(f["address"], r) for f in functions for r in f.get("references", [])]
    expected = Counter(("f_" + src, "f_" + r["to"], r["at"], r["kind"])
                       for src, r in refs if r["to"] in entries)
    assert expected and expected == Counter((a, b, d["at"], d["EdgeType"]) for a, b, d in g.edges(data=True))
    assert int(g.graph["OmittedReferences"]) == len(refs) - sum(expected.values())
    for f in functions:
        if f.get("blocks"):
            address = f["address"]
            flow = compare_pair(args.binary, path, [address], args.dot, address)
            graphs[address] = flow
            assert len(flow) == len(f["blocks"])
            assert Counter(flow.edges()) == Counter(("b_" + b["start"], "b_" + t)
                                                    for b in f["blocks"] for t in b["next"])
    assert len(graphs) > 1
    print("Sample graphs (vertices, edges):", {k: (len(v), v.number_of_edges()) for k, v in graphs.items()})
    if args.ghidra:
        ghidra_check(args.ghidra.resolve(), work, graphs)


def xml_check(args, work):
    xml = work / "saved.xml"
    xml.write_text("""<PROGRAM NAME="sample" EXE_FORMAT="Raw Binary" IMAGE_BASE="00001000">
  <PROCESSOR NAME="x86" LANGUAGE_PROVIDER="x86:LE:64:default:windows" ENDIAN="little"/>
  <SYMBOL_TABLE><SYMBOL ADDRESS="00001020" NAME="data&amp;more" NAMESPACE="pkg" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
  <FUNCTIONS>
    <FUNCTION ENTRY_POINT="00001000" NAME="start"><ADDRESS_RANGE START="00001000" END="0000100F"/></FUNCTION>
  </FUNCTIONS>
  <MARKUP>
    <MEMORY_REFERENCE ADDRESS="00001004" TO_ADDRESS="00001020" PRIMARY="y" OPERAND_INDEX="0x1" USER_DEFINED="n"/>
    <MEMORY_REFERENCE ADDRESS="00001004" TO_ADDRESS="00001020" PRIMARY="n" OPERAND_INDEX="0x2" USER_DEFINED="y"/>
  </MARKUP>
</PROGRAM>
""", encoding="utf-8")
    path = work / "saved.json"
    path.write_bytes(run(args.binary, "import-xml", xml))
    g = compare_pair(args.binary, path, [], args.dot)
    assert set(g) == {"f_0x1000", "l_0x1020"} and g.nodes["l_0x1020"]["Name"] == "data&more"
    assert g.graph["source"] == "ghidra_xml" and g.graph["MirroredReferences"] == "2"
    assert g.graph["OmittedReferences"] == "0" and g.number_of_edges() == 2
    assert {(d["operand_index"], d["primary"], d["user_defined"]) for _, _, d in g.edges(data=True)} == {
        ("0x1", "y", "n"), ("0x2", "n", "y")}
    print("PROGRAM XML import preserved both operands and suppressed both mirrored copies")


def ring_check(args, work):
    n = 4096
    fs = [dict(address=hex(16 * i), name=f"fn_{i}",
               references=[dict(at=hex(16 * i + 1), to=hex(16 * ((i + 1) % n)), kind="call")])
          for i in range(n)]
    path = work / "ring.json"
    path.write_text(json.dumps(dict(bloodwork_project=1, functions=fs)), encoding="utf-8")
    g = nx.read_graphml(io.BytesIO(run(args.binary, "export-graph", path, "graphml")))
    assert len(g) == n == g.number_of_edges() and nx.is_strongly_connected(g)
    print(f"NetworkX recovered the {n}-function cycle")


def fixture_check(args, work):
    path = work / "edited.json"
    name = 'café λ <&> "quoted" \\N\\l\r\n\t 😃'
    ref = dict(at="0x11", to="0x20", kind="call", operand=-1, source="IMPORTED", primary=False,
               type_id=3, symbol_id="18446744073709551615")
    refs = [ref, ref, dict(ref, operand=2), dict(ref, kind="read", to="0x42"),
            dict(ref, to="0x43"), dict(ref, to="0x44")]
    blocks = [dict(start="0x10", end="0x14", next=["0x14", "0x10", "0x14"]),
              dict(start="0x14", end="0x20", next=["0x10"])]
    f = {"address": "0x0010", "name": name, "original_name": "old", "start_evidence": "pattern",
         "import": False, "references": refs, "blocks": blocks}
    imported = {"address": "0x20", "name": "sink", "import": True}
    labels = [dict(address="0x42", name="data", namespace="Exsanguinate", exsanguinate_label=True),
              dict(address="0x43", name="alias1"), dict(address="0x43", name="alias2")]
    project = dict(bloodwork_project=1, functions=[f, imported], labels=labels, strings=[],
                   omitted_non_memory_references=7,
                   references=[dict(reversed(list(ref.items()))), dict(ref, at="0x10", to="0x10"),
                               dict(ref, at="0x12"), dict(ref, at="0x42", kind="memory")])

    def save(value):
        path.write_text(json.dumps(value, indent=2), encoding="utf-8")

    def reject(*argv):
        p = subprocess.run([args.binary, "export-graph", path, *argv], capture_output=True, timeout=10)
        assert p.returncode in (1, 2) and p.stderr and not p.stdout, (argv, p)

    save(dict(bloodwork_project=1, functions=[]))
    empty = compare_pair(args.binary, path, [], args.dot)
    assert len(empty) == empty.number_of_edges() == 0
    save(project)
    g = compare_pair(args.binary, path, [], args.dot)
    assert set(g) == {"f_0x10", "f_0x20", "l_0x42"} and g.number_of_edges() == 6
    assert g.graph["omitted_non_memory_references"] == "7"
    assert g.graph["MirroredReferences"] == "1" and g.graph["OmittedReferences"] == "3"
    assert g.nodes["f_0x10"]["original_name"] == "old" and g.nodes["f_0x10"]["Name"] == name
    assert g.nodes["f_0x20"]["import"] == "true" and g.nodes["l_0x42"]["VertexType"] == "Label"
    assert g.number_of_edges("f_0x10", "f_0x20") == 3
    for _, _, d in g.edges(data=True):
        assert d["symbol_id"] == ref["symbol_id"] and d["primary"] == "false"
        assert json.loads(d["Reference"]) in refs + project["references"]
        assert d["Reference"].encode() in path.read_bytes()
    flow = compare_pair(args.binary, path, [name], args.dot)
    assert len(flow) == 2 and flow.number_of_edges() == 4 and flow.graph["FunctionName"] == name
    assert run(args.binary, "export-graph", path, "dot", name) == run(args.binary, "export-graph", path, "dot", "16")
    reject("dot", "sink")
    reject("xml")
    reject("dot", "missing")
    reject("dot", "")
    save(dict(project, functions=[imported, dict(f, name="new", references=refs[::-1])]))
    reordered = compare_pair(args.binary, path, [], args.dot)
    assert set(g.edges(keys=True)) == set(reordered.edges(keys=True))
    big = [dict(start=hex(i), end=hex(i + 1), next=[hex(i)]) for i in range(16, 146)]
    save(dict(project, functions=[dict(f, blocks=big)]))
    large = nx.read_graphml(io.BytesIO(run(args.binary, "export-graph", path, "graphml", "0x10")))
    assert len(large) == large.number_of_edges() == 130
    save(dict(project, functions=[f, dict(imported, name=name)]))
    reject("graphml", name)
    for rows in [[], [dict(blocks[0], next=["0x16"])], [dict(blocks[0], end="0x10")],
                 [dict(blocks[0], end="0x15"), blocks[1]], [blocks[1]], blocks * 2]:
        save(dict(project, functions=[dict(f, blocks=rows)]))
        reject("graphml", "0x10")
    for value in [None, dict(project, bloodwork_project=2), dict(project, references={}),
                  dict(project, functions=[f, dict(f, address="0x10")]),
                  dict(project, functions=[dict(f, name="nul\0")]),
                  dict(project, functions=[dict(f, name="\ufffe")]),
                  dict(project, functions=[dict(f, address="0x+1")]),
                  dict(project, references=[dict(ref, to="bad")])]:
        save(value)
        reject("graphml")
        reject("dot")
    path.write_bytes(b'{"bloodwork_project":1,"functions":[],"functions":[]}')
    reject("dot")
    print("Edited names, labels, parallel edges, loops, exact reference records, stable IDs and rejections passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--ghidra", type=Path, help="Ghidra installation's Ghidra directory")
    parser.add_argument("--dot", default=shutil.which("dot"), help="Graphviz dot with -Tdot_json support")
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    with TemporaryDirectory(dir=args.binary.parent) as temp:
        sample_check(args, Path(temp))
        xml_check(args, Path(temp))
        fixture_check(args, Path(temp))
        ring_check(args, Path(temp))
