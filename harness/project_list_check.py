"""Check sang project list on synthetic XML without a Ghidra install."""

import subprocess
import sys
import tempfile
from pathlib import Path


def check(sang: Path, path: Path) -> None:
    def run(source: str, *args: str) -> subprocess.CompletedProcess:
        path.write_bytes(source.encode("utf-8"))
        return subprocess.run(
            [sang, "project", "list", path, *args], capture_output=True, timeout=5
        )

    xml = """<?xml version="1.0"?>
<PROGRAM>
  <SYMBOL_TABLE>
    <SYMBOL ADDRESS="ram:0010" TYPE="function" NAMESPACE="outer::inner"
            PRIMARY="y" SOURCE_TYPE="USER_DEFINED" NAME="f&amp;g"/>
    <SYMBOL ADDRESS="0010" TYPE="global" NAME="other"><!-- note --></SYMBOL>
  </SYMBOL_TABLE>
  <EXTRA><COMMENTS><COMMENT TYPE="PRE">ignored</COMMENT></COMMENTS></EXTRA>
  <COMMENTS>
    <COMMENT ADDRESS="ram:0010" TYPE="PRE">α&amp;
<![CDATA[<literal>&amp;]]><!-- ignored -->&#9;&#13;\\tail</COMMENT>
    <COMMENT ADDRESS="ram:0010" TYPE="EOL"/>
    <COMMENT ADDRESS="ram:0010" TYPE="EOL"/>
  </COMMENTS>
  <BOOKMARKS>
    <BOOKMARK ADDRESS="ram:0010" TYPE="Note" CATEGORY="a&#9;b"
              DESCRIPTION="line&#10;two &quot;quoted&quot;"/>
    <BOOKMARK ADDRESS="0010" TYPE="Analysis"/>
  </BOOKMARKS>
</PROGRAM>
"""
    rows = [
        "label\tram:0010\tfunction\t\touter::inner\ty\tUSER_DEFINED\tf&g\n",
        "label\t0010\tglobal\t\t\t\t\tother\n",
        "comment\tram:0010\tPRE\t\t\t\t\tα&\\n<literal>&amp;\\t\\r\\\\tail\n",
        "comment\tram:0010\tEOL\t\t\t\t\t\n",
        "comment\tram:0010\tEOL\t\t\t\t\t\n",
        'bookmark\tram:0010\tNote\ta\\tb\t\t\t\tline\\ntwo "quoted"\n',
        "bookmark\t0010\tAnalysis\t\t\t\t\t\n",
    ]
    for args, expected in (
        ((), rows),
        (("",), rows),
        (("ram:0010",), [rows[i] for i in (0, 2, 3, 4, 5)]),
        (("0010",), [rows[1], rows[6]]),
        (("ram:001",), []),
        (("RAM:0010",), []),
    ):
        result = run(xml, *args)
        assert result.returncode == 0, (args, result.returncode, result.stderr)
        assert result.stdout == "".join(expected).encode("utf-8"), (args, result.stdout)

    result = run("<PROGRAM/>")
    assert result.returncode == 0 and result.stdout == b"", result

    for invalid in (
        "",
        "<OTHER/>",
        "<PROGRAM>",
        xml + "<PROGRAM/>",
        xml.replace("</COMMENTS>", "</SYMBOL_TABLE>"),
        xml.replace('ADDRESS="0010" TYPE="Analysis"', 'TYPE="Analysis"'),
        xml.replace('ADDRESS="ram:0010" TYPE="EOL"', 'ADDRESS="ram:0010"'),
        xml.replace('NAME="other"', 'NAME=""'),
        xml.replace("<!-- ignored -->", "<nested/>"),
        xml.replace("<!-- note -->", "<nested/>"),
    ):
        for args in ((), ("no-match",)):
            result = run(invalid, *args)
            assert result.returncode > 0 and result.stdout == b"", result

    result = run(xml, "ram:0010", "extra")
    assert result.returncode > 0 and result.stdout == b"", result
    print("Project list ordering, fields, escaping, exact filtering and rejection checks passed")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} /path/to/sang")
    with tempfile.TemporaryDirectory() as directory:
        check(Path(sys.argv[1]).resolve(), Path(directory) / "project.xml")
