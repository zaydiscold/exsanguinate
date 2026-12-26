"""Check sang project diff using synthetic Ghidra PROGRAM XML."""

import argparse
from pathlib import Path
import subprocess
import tempfile


def program(comments="", bookmarks="", symbols="", *, reverse=False):
    sections = [
        f"<COMMENTS>{comments}</COMMENTS>",
        f"<BOOKMARKS>{bookmarks}</BOOKMARKS>",
        f"<SYMBOL_TABLE>{symbols}</SYMBOL_TABLE>",
    ]
    if reverse:
        sections.reverse()
    return "<PROGRAM>" + "".join(sections) + "</PROGRAM>"


def record(kind, address, typ="", category="", scope="", primary="", source="", value=""):
    return "\t".join((kind, address, typ, category, scope, primary, source, value))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sang", type=Path)
    args = parser.parse_args()
    sang = args.sang.resolve()

    old_comment = '<COMMENT ADDRESS="1000" TYPE="EOL">old &amp; text</COMMENT>'
    new_comment = '<COMMENT TYPE="EOL" ADDRESS="1000">new&#10;line&#9;tab</COMMENT>'
    old_bookmark = '<BOOKMARK ADDRESS="1000" TYPE="Note" CATEGORY="audit" DESCRIPTION="old"/>'
    new_bookmark = old_bookmark.replace('DESCRIPTION="old"', 'DESCRIPTION="new"')
    removed = '<BOOKMARK ADDRESS="1000" TYPE="Info" CATEGORY="audit" DESCRIPTION="gone"/>'
    alias = '<SYMBOL ADDRESS="1000" NAME="alias" NAMESPACE="ns" SOURCE_TYPE="IMPORTED"/>'
    old_label = '<SYMBOL ADDRESS="1000" NAME="entry" NAMESPACE="ns" PRIMARY="y" SOURCE_TYPE="DEFAULT"/>'
    new_label = old_label.replace('PRIMARY="y"', 'PRIMARY="n"').replace("DEFAULT", "USER_DEFINED")
    other_scope = '<SYMBOL ADDRESS="1000" NAME="entry" NAMESPACE="other" PRIMARY="y"/>'
    new_alias = '<SYMBOL ADDRESS="1000" NAME="new_alias" NAMESPACE="ns"/>'
    old = program(old_comment, old_bookmark + removed, old_label + alias + other_scope)
    new = program(new_comment, new_bookmark, alias + new_alias + other_scope + new_label)
    reordered = program(old_comment, removed + old_bookmark, other_scope + alias + old_label, reverse=True)

    expected = [
        "-\t" + record("bookmark", "1000", "Info", "audit", value="gone"),
        "~\t" + record("bookmark", "1000", "Note", "audit", value="old")
        + "\t" + record("bookmark", "1000", "Note", "audit", value="new"),
        "~\t" + record("comment", "1000", "EOL", value="old & text")
        + "\t" + record("comment", "1000", "EOL", value=r"new\nline\ttab"),
        "~\t" + record("label", "1000", scope="ns", primary="y", source="DEFAULT", value="entry")
        + "\t" + record("label", "1000", scope="ns", primary="n", source="USER_DEFINED", value="entry"),
        "+\t" + record("label", "1000", scope="ns", value="new_alias"),
    ]

    with tempfile.TemporaryDirectory(prefix="sang-project-diff-") as tmp:
        before, after = (Path(tmp) / name for name in ("before.xml", "after.xml"))

        def diff(left, right):
            before.write_text(left, encoding="utf-8")
            after.write_text(right, encoding="utf-8")
            return subprocess.run(
                [sang, "project", "diff", before, after],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )

        for left, right, lines in [
            (old, new, expected),
            (reordered, new, expected),
            (old, reordered, []),
            (old, old, []),
            ('<PROGRAM/>', '<PROGRAM/>', []),
        ]:
            result = diff(left, right)
            assert result.returncode == 0, result
            assert result.stdout.splitlines() == lines, result

        duplicate_before = program(old_comment * 2)
        result = diff(duplicate_before, program(old_comment))
        assert result.returncode == 0, result
        assert result.stdout.splitlines() == [
            "-\t" + record("comment", "1000", "EOL", value="old & text")
        ], result

        result = diff(program(symbols=alias), program(symbols=new_alias))
        assert result.returncode == 0, result
        assert result.stdout.splitlines() == [
            "-\t" + record("label", "1000", scope="ns", source="IMPORTED", value="alias"),
            "+\t" + record("label", "1000", scope="ns", value="new_alias"),
        ], result

        result = diff(duplicate_before, program(new_comment * 2))
        assert result.returncode == 0, result
        assert result.stdout.splitlines() == [
            "-\t" + record("comment", "1000", "EOL", value="old & text"),
        ] * 2 + [
            "+\t" + record("comment", "1000", "EOL", value=r"new\nline\ttab"),
        ] * 2, result

        for invalid in (
            "",
            "<NOT_PROGRAM/>",
            "<PROGRAM><COMMENTS></PROGRAM>",
            '<PROGRAM><COMMENTS><COMMENT TYPE="EOL"/></COMMENTS></PROGRAM>',
        ):
            for left, right in ((invalid, old), (old, invalid)):
                result = diff(left, right)
                assert result.returncode != 0 and not result.stdout and result.stderr, result

    print("sang project diff checks passed")


if __name__ == "__main__":
    main()
