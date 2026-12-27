"""Verify offline workbench edits by importing the exported XML into Ghidra."""
from pathlib import Path
import argparse
import os
import subprocess
import tempfile

from export_xml_check import initialized_fixture
from slot import slot

HERE = Path(__file__).resolve().parent
SCRIPT = """import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;

public class DeskEdits extends GhidraScript {
    @Override
    public void run() throws Exception {
        var at = toAddr(0x401008);
        var symbol = currentProgram.getSymbolTable().getPrimarySymbol(at);
        if (symbol == null || !"Exsanguinate::reviewed_data".equals(symbol.getName(true)) ||
                symbol.getSource() != SourceType.USER_DEFINED)
            throw new IllegalStateException("label " + symbol);
        if (!"Saved & reviewed".equals(currentProgram.getListing().getComment(CommentType.EOL, at)))
            throw new IllegalStateException("comment");
        if (currentProgram.getBookmarkManager().getBookmark(at, "Note", "Exsanguinate") == null)
            throw new IllegalStateException("bookmark");
        if (currentProgram.getMemory().getByte(at) != 12)
            throw new IllegalStateException("initialized bytes");
        var f = getFunctionAt(toAddr(0x400000));
        if (f == null || f.getBody().getNumAddresses() != 4 || !f.getBody().contains(toAddr(0x400010)))
            throw new IllegalStateException("function body");
        println("DESK_EDITS_OK");
    }
}
"""


def check(binary, demo, work, tree):
    env = dict(os.environ, DESK_XML_SESSION=str(work))
    if tree:
        from export_xml_ghidra import ghidra
        from gzf_annotations import fixture
        sample = work / 'sample.bin'
        sample.write_bytes(bytes(32) + b'hello' + bytes(91))
        ghidra(sample, 'Tree', 'XML_SEEDED', '-loader', 'BinaryLoader',
               '-processor', 'x86:LE:64:default', '-postScript', 'XmlInterchange.java',
               'seed', work / 'real.xml')
        fixture(work)
        env['DESK_TREE_SESSION'] = str(work)
    sidecar = work / 'source.bytes'
    sidecar.write_bytes(bytes(range(36)))
    (work / 'source.xml').write_text(initialized_fixture(), encoding='utf-8')
    subprocess.run(['node', HERE / 'desk_runtime.mjs', binary, demo],
                   env=env, check=True, timeout=90)
    if tree:
        returned = work / 'returned.xml'
        returned.write_bytes(subprocess.check_output(
            [binary, 'export-xml', work / 'returned.json', work / 'real.bytes']))
        ghidra(returned, 'TreeResult', 'XML_VERIFIED',
               '-postScript', 'XmlInterchange.java', 'verify')
    xml = work / 'edited.xml'
    xml.write_bytes(subprocess.check_output([binary, 'export-xml', work / 'edited.json', sidecar]))
    (work / 'DeskEdits.java').write_text(SCRIPT, encoding='utf-8')
    with slot('ghidra'):
        result = subprocess.run(['analyzeHeadless', work, 'Desk', '-import', xml, '-max-cpu', '1',
                                 '-noanalysis', '-deleteProject', '-scriptPath', work,
                                 '-postScript', 'DeskEdits.java'], text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=120)
    if result.returncode or 'DeskEdits.java> DESK_EDITS_OK' not in result.stdout:
        raise RuntimeError(result.stdout[-4500:])
    print('Ghidra verified the workbench label, comment, bookmark, initialized byte and disjoint body.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('demo', type=Path)
    parser.add_argument('--tree', action='store_true', help='Also exercise Ghidra XML and GZF project trees')
    args = parser.parse_args()
    build = HERE.parent / 'build'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build, prefix='desk-xml-') as tmp:
        check(args.binary.resolve(), args.demo.resolve(), Path(tmp), args.tree)
