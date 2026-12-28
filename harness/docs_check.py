#!/usr/bin/env python3
"""Check published Exsanguinate Markdown with the Python standard library.

Pass --root for an extracted release tree and --binary for its built executable.
Relative targets are checked offline. CLI examples are inspected, never executed.
"""

import argparse
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
from hashlib import sha256
from html import unescape
from pathlib import Path
import os
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit


PRIVATE = {"BRIEF.md", "docs/swarm/BRIEF.md", "docs/lanes/.keep"}
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
CODE = re.compile(r"(?<![\\`])(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.S)
ATX = re.compile(r"^ {0,3}#{1,6}(?:[ \t]+(.*)|$)")
SETEXT = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
# This covers escaped characters and destinations with two levels of parentheses.
PLAIN = r"(?:\\[^\n]|[^\s()<>\\])"
BALANCED = rf"\((?:{PLAIN}|\({PLAIN}*\))*\)"
DESTINATION = rf"(?:<[^<>\n]*>|(?:{PLAIN}|{BALANCED})+)"
TITLE = r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))'''
LABEL = r"(?:\\.|[^\[\]\\]|\[(?:\\.|[^\[\]\\])*\])*"
LINK = re.compile(
    rf"(?<!\\)\[({LABEL})\]\([ \t\n]*({DESTINATION})?"
    rf"(?:[ \t\n]+{TITLE})?[ \t\n]*\)"
)
REFERENCE = re.compile(
    rf"^ {{0,3}}\[(?!\^)({LABEL})\]:[ \t]*(?:\n {{0,3}})?({DESTINATION})"
    rf"(?:(?:[ \t]+|[ \t]*\n {{0,3}}){TITLE})?[ \t]*$", re.M
)
HTML_TAG = re.compile(r'''<([a-z][\w-]*)((?:[^'"<>]|"[^"]*"|'[^']*')*)>''', re.I)
ATTRIBUTE = re.compile(r'''([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?''')
AUTOLINK = re.compile(r"<(?:[a-zA-Z][a-zA-Z\d+.-]*:[^\s<>]*|[^\s<>@]+@[^\s<>@]+)>")
URL = re.compile(r"\b(?:https?|mailto):[^\s<>]+", re.I)
LEGACY_REPOSITORY = re.compile(r"\bgithub\.com/zaydiscold/(?:bloodwork|sanguinate)(?![\w-])", re.I)
ESCAPE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\]\\^_`{|}~])")
LEGACY_PROSE = re.compile(r"(?<![\w/.-])(?:Bloodwork|Sanguinate)(?![\w/-])", re.I)
LEGACY_CODE = re.compile(r"(?:^|/)(?:bw|sanguinate|sang)(?:\s|$)")
SHELL_LANGUAGES = {"", "sh", "shell", "bash", "zsh", "console", "shell-session"}
USAGE = re.compile(r"^\s*(?:usage:\s*)?exsanguinate\s+(.+)$", re.M)
WORD = r"[a-z][a-z\d-]*"
EXE = r"(?:[^\s\"'`<>|;]*/)?(?:exsanguinate|sanguinate|sang|bw)"
VARIABLE = r"\$(?:\{[A-Za-z_]\w*\}|[A-Za-z_]\w*)"
INVOCATION = re.compile(
    rf"^\s*(?:\$\s+)?(?:(?:command|(?:\S*/)?time)(?:\s+-[\w-]+)*\s+)?"
    rf"[\"']?({EXE}|{VARIABLE})[\"']?(?=\s|$)\s*(.*)$"
)
SHELL_ASSIGNMENT = re.compile(rf"^\s*(?:export\s+)?([A-Za-z_]\w*)=[\"']?({EXE})[\"']?\s*$")
# Intentional references in the release copy. Each pattern covers the name in context.
COMPATIBILITY = {
    "FINDINGS.md": (r"Bloodwork prototype notes",),
    "README.md": (
        r"`sanguinate` and `sang` aliases", r"(?:alias(?:es)?|symlinks?) `sanguinate` and `sang`",
        r"(?:legacy|compatibility) (?:aliases |symlinks )?`sanguinate` and `sang`",
        r"(?:`sanguinate` and `sang`) (?:remain|are) (?:available as )?(?:legacy |compatibility )?aliases",
    ),
    "docs/lanes/workbench.md": (r"Old Sanguinate note bookmarks",),
    "docs/lanes/markup-table.md": (r"Exsanguinate or Sanguinate category",),
    "docs/lanes/transfer.md": (r"legacy `Sanguinate` category",),
}
# The existing dated prototype prose and its old reproduction command survive the
# rename. Fingerprint individual lines so new text in either document gets audited.
HISTORICAL_LINES = {
    'STATUS.md': {
        '5b55b3e7c5b82e18', '9c7d79e08d51660f', 'af68ad4e754b6eb3', '191bcb03052ce0f6',
        '665f9b4e365d3929', 'c6f89f6142b09f0e', '4a9744e3e3063400', 'a2548c55598a687a',
        '34ae422a83ba3f5e', '1ae1cf5a529f9756', '7fe69ee598e25d8a', 'f0a8d629c72cb1cb',
        'd601c755e4c334f5', '786921d67587d201', '9ebb632da7e7ec80',
    },
    'VERSUS-GHIDRA.md': {
        'b542782d97b30cd8', '618aed40224d6637', 'e1f6a88e4e01682b', '93ca0a09890773d2',
        '81cfe012c95c247a', 'b05698d213bfa7b3', '8decb1d00bb4ebd7', 'c24f005dfd09538d',
        'd496df298ebe43bc', '0e5b94a3d17be51d', '286db9be042cccb0', 'e1f33e277d884460',
        'b179643e68ab097d', '1cf42d9eb1236f67', '48d76d48334fc950', 'c69c05d9aba6455b',
        '9f6dfec90084efdc', '8fa5ce4d60e8d722', '4603376484a82824',
    },
}


def blank(match):
    return blank_text(match.group())


def blank_text(text):
    return re.sub(r"[^\n]", " ", text)


def document_parts(text):
    """Return line-aligned Markdown and shell examples with original line numbers."""
    markdown, commands = [], []
    fence = None
    language = None
    indented = False
    in_comment = False
    for number, line in enumerate(text.splitlines(), 1):
        content = re.sub(r"^(?: {0,3}>[ \t]?)+", "", line)
        marker = FENCE.match(content) if not in_comment else None
        if fence:
            if marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence) and not marker[2].strip():
                fence = None
            elif language in SHELL_LANGUAGES:
                commands.append((number, content))
            markdown.append("")
        elif marker and not (marker[1][0] == "`" and "`" in marker[2]):
            fence = marker[1]
            info = marker[2].strip().split()
            language = info[0].lower() if info else ""
            commands.append((number, None))
            markdown.append("")
            indented = False
        elif line.startswith(("    ", "\t")) and (indented or not markdown or not markdown[-1].strip()):
            markdown.append("")
            indented = True
        else:
            markdown.append(line)
            indented = indented and not line.strip()
            outside_code = CODE.sub(blank, line)
            for token in re.findall(r"<!--|-->", outside_code):
                in_comment = token == "<!--"
    markdown = "\n".join(markdown)
    # Locate comment openings outside inline code while preserving source offsets.
    for match in reversed(list(COMMENT.finditer(CODE.sub(blank, markdown)))):
        start, end = match.span()
        markdown = markdown[:start] + blank_text(markdown[start:end]) + markdown[end:]
    return markdown, commands


def html_attributes(match):
    attributes = {}
    for key, double, single, bare in ATTRIBUTE.findall(match[2]):
        attributes[key.lower()] = double or single or bare
    return attributes


def markup(text):
    """Return linked ranges and prose with destinations, titles and HTML removed."""
    shielded = CODE.sub(blank, text)
    links = []
    prose = list(text)
    matches = [(match.start(), kind, match) for kind, pattern in
               enumerate((REFERENCE, LINK, AUTOLINK, HTML_TAG)) for match in pattern.finditer(shielded)]
    consumed = 0
    for offset, kind, match in sorted(matches, key=lambda item: item[:2]):
        if offset < consumed:
            continue
        start, end = match.span()
        if kind in {0, 1}:
            if match[2] is not None:
                links.append((offset, text[slice(*match.span(2))]))
            if kind == 1:
                start = match.end(1) + 1
        elif kind == 3:
            attr = {"a": "href", "img": "src"}.get(match[1].lower())
            destination = html_attributes(match).get(attr)
            if destination is not None:
                links.append((offset, destination))
        prose[start:end] = blank_text(text[start:end])
        consumed = end
    return links, "".join(prose)


def html_anchors(text):
    anchors = set()
    for match in HTML_TAG.finditer(text):
        attrs = html_attributes(match)
        if attrs.get("id"):
            anchors.add(unescape(attrs["id"]))
        if match[1].lower() == "a" and attrs.get("name"):
            anchors.add(unescape(attrs["name"]))
    return anchors


def anchors(path):
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".htm", ".html"}:
        return html_anchors(COMMENT.sub(blank, text))
    markdown, _ = document_parts(text)
    explicit = html_anchors(CODE.sub(blank, markdown))
    _, prose = markup(markdown)
    used = set()
    previous = ""
    for line in prose.splitlines():
        heading = ATX.match(line)
        if heading:
            title = re.sub(r"\s+#+\s*$", "", heading[1] or "")
        elif SETEXT.match(line) and previous.strip() and not re.match(r"\s*(?:[-+*>]|#{1,6}\s|\|)", previous):
            title = previous
        else:
            previous = line
            continue
        title = ESCAPE.sub(r"\1", unescape(re.sub(r"<[^>]+>", "", title))).strip().lower()
        title = CODE.sub(lambda match: match[2], title)
        title = re.sub(r"(?<!\w)_+|_+(?!\w)", "", title)
        base = re.sub(r"[^\w -]", "", title).replace(" ", "-")
        if base:
            slug, duplicate = base, 0
            while slug in used:
                duplicate += 1
                slug = f"{base}-{duplicate}"
            used.add(slug)
        previous = ""
    return explicit | used


@lru_cache(maxsize=None)
def entries(directory):
    return {child.name for child in directory.iterdir()}


def check_target(root, source, destination, anchor_cache):
    if destination.startswith("<") and destination.endswith(">"):
        destination = destination[1:-1]
    destination = unescape(ESCAPE.sub(r"\1", destination))
    try:
        url = urlsplit(destination)
    except ValueError as error:
        return f"invalid link {destination!r}: {error}"
    if url.scheme or url.netloc:
        return None
    base = root if url.path.startswith("/") else source.parent
    path = unquote(url.path)
    if "\0" in path:
        return f"invalid link {destination!r}: null byte in target"
    target = Path(os.path.normpath(base / path.lstrip("/"))) if path else source
    resolved = target.resolve()
    if (root not in (target, *target.parents) or root not in (resolved, *resolved.parents)):
        return f"link escapes release tree: {destination!r}"
    candidate = root
    for component in target.relative_to(root).parts:
        if not candidate.is_dir() or component not in entries(candidate):
            return f"missing link target (case-sensitive): {destination!r}"
        candidate /= component
    if target.relative_to(root).as_posix() in PRIVATE:
        return f"link targets a private release exclusion: {destination!r}"
    if target.is_dir() and path and target.joinpath("README.md").is_file():
        target /= "README.md"
    fragment = unquote(url.fragment)
    if not fragment:
        return None
    if target.suffix.lower() in {".md", ".markdown", ".html", ".htm"} and target.is_file():
        if target not in anchor_cache:
            anchor_cache[target] = anchors(target)
        if fragment not in anchor_cache[target]:
            return f"missing anchor #{fragment} in {target.relative_to(root).as_posix()}"
    elif target.is_file() and (match := re.fullmatch(r"L([1-9]\d*)(?:-L([1-9]\d*))?", fragment)):
        with target.open("rb") as stream:
            total = sum(1 for _ in stream)
        start = int(match[1])
        if not start <= int(match[2] or start) <= total:
            return f"missing line anchor #{fragment} in {target.relative_to(root).as_posix()}"
    return None


def cli_commands(binary, root):
    process = subprocess.run([str(binary), "--help"], cwd=root, capture_output=True,
                             text=True, encoding="utf-8", timeout=10, check=True)
    commands = defaultdict(set)
    direct = set()
    for invocation in USAGE.findall(process.stdout + "\n" + process.stderr):
        words = re.sub(r"^(?:\[[^\]]+\]\s+)+", "", invocation).split()
        if not words or not re.fullmatch(rf"{WORD}(?:\|{WORD})*", words[0]):
            continue
        for command in words[0].split("|"):
            commands[command]
            if len(words) > 1 and re.fullmatch(rf"{WORD}(?:\|{WORD})*", words[1]):
                commands[command].update(words[1].split("|"))
            elif len(words) == 2 and words[1][0].isupper():
                direct.add(command)
    # A command may accept either a single input path or a named subcommand.
    for command in direct:
        if commands[command]:
            commands[command].add("<path>")
    if not commands:
        raise ValueError("no Exsanguinate usage lines found in --help")
    return commands


def check_command(arguments, commands, *, group_allowed=False):
    words = arguments.split()
    while words and words[0] in {"--arm64", "--x86-64"}:
        words.pop(0)
    if not words or words[0] in {"--help", "-h"}:
        return None
    command = words[0]
    if command not in commands:
        return f"command absent from --help: {command!r}"
    if group_allowed and len(words) == 1:
        return None
    if "<path>" in commands[command] and len(words) == 2:
        return None
    if commands[command] and (len(words) < 2 or words[1] not in commands[command]):
        detail = " ".join(words[:2])
        return f"subcommand absent from --help: {detail!r} (expected {', '.join(sorted(commands[command]))})"
    return None


def invocation_issue(line, commands, aliases):
    match = INVOCATION.match(line)
    if not match:
        return None, False
    executable = match[1]
    if executable.startswith("$"):
        executable = aliases.get(executable.strip("${}"), "")
        if not executable:
            return None, False
    name = executable.rsplit("/", 1)[-1]
    if name != "exsanguinate":
        return f"legacy executable in example: {name!r}", False
    return check_command(match[2], commands) if commands is not None else None, bool(match[2])


def workflow_commands(cell, commands):
    group = None
    previous = 0
    for match in CODE.finditer(cell):
        example = match[2]
        if not re.fullmatch(rf"{WORD}(?: (?:--)?{WORD})?", example):
            continue
        command, _, detail = example.partition(" ")
        separator = cell[previous:match.start()]
        if group and not detail and re.fullmatch(r"\s*,?\s*(?:(?:and|or)\s+)?", separator):
            yield f"{group} {example}"
        else:
            group = command if detail and commands.get(command) else None
            yield example
        previous = match.end()


def shell_lines(lines):
    pending = ""
    for number, line in lines:
        if line is None:
            pending = ""
            yield number, None
            continue
        if not pending:
            start = number
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
        else:
            yield start, pending + line
            pending = ""


def audit_document(root, file, commands, anchor_cache):
    relative = file.relative_to(root).as_posix()
    original = file.read_text(encoding="utf-8").splitlines()
    markdown, shell = document_parts("\n".join(original))
    links, prose = markup(markdown)
    breaks = [-1, *(match.start() for match in re.finditer("\n", markdown))]
    errors = []
    link_count = 0
    example_count = 0
    aliases = {}

    def historical(number):
        key = sha256(original[number - 1].strip().encode("utf-8")).hexdigest()[:16]
        return key in HISTORICAL_LINES.get(relative, ())

    for position, destination in links:
        if LEGACY_REPOSITORY.search(destination):
            errors.append((bisect_right(breaks, position - 1), "link uses a legacy project repository name"))
        issue = check_target(root, file, destination, anchor_cache)
        if issue:
            errors.append((bisect_right(breaks, position - 1), issue))
        if not re.match(r"(?:<)?(?:[a-z][\w+.-]*:|//)", destination, re.I):
            link_count += 1
    workflows = False
    for number, line in enumerate(prose.splitlines(), 1):
        if heading := ATX.match(line):
            workflows = relative == "README.md" and heading[1] == "Workflows"
        if historical(number):
            continue
        identity = URL.sub("", line)
        for pattern in COMPATIBILITY.get(relative, ()):
            identity = re.sub(pattern, "", identity, count=1)
        if names := sorted({match[0] for match in LEGACY_PROSE.finditer(identity)}):
            errors.append((number, f"legacy project name in public copy: {', '.join(names)}"))
        elif any(LEGACY_CODE.search(span[1]) for span in CODE.findall(identity)):
            errors.append((number, "legacy executable in public copy"))
        if workflows and line.startswith("|") and commands is not None:
            cell = line.rsplit("|", 2)[-2]
            for example in workflow_commands(cell, commands):
                issue = check_command(example, commands, group_allowed=True)
                example_count += 1
                if issue:
                    errors.append((number, issue))
        else:
            for _, example in CODE.findall(line):
                if not LEGACY_CODE.search(example):
                    issue, checked = invocation_issue(example, commands, {})
                    example_count += checked
                    if issue:
                        errors.append((number, issue))

    for number, line in shell_lines(shell):
        if line is None:
            aliases.clear()
            continue
        if line.lstrip().startswith("#"):
            continue
        if assignment := SHELL_ASSIGNMENT.match(line):
            aliases[assignment[1]] = assignment[2]
        if historical(number):
            continue
        if LEGACY_REPOSITORY.search(line):
            errors.append((number, "command example uses a legacy project repository name"))
        issue, checked = invocation_issue(line, commands, aliases)
        example_count += checked
        if issue:
            errors.append((number, issue))
    return sorted(set(errors)), link_count, example_count


def markdown_files(root):
    for directory, subdirs, files in os.walk(root):
        location = Path(directory)
        subdirs[:] = sorted(name for name in subdirs
                            if name != ".git" and not (location == root and name == "build"))
        for name in sorted(files):
            file = location / name
            if (file.suffix.lower() in {".md", ".markdown"} and not file.is_symlink()
                    and file.relative_to(root).as_posix() not in PRIVATE):
                yield file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default_root = Path(__file__).resolve().parent.parent
    parser.add_argument("--root", type=Path, default=default_root if (default_root / "README.md").is_file() else Path.cwd())
    parser.add_argument("--binary", type=Path, help="local Exsanguinate binary used only for --help")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"release tree is not a directory: {root}")
    binary = args.binary or next((path for path in (root / "build/exsanguinate", root / "build/current/exsanguinate")
                                 if path.is_file()), None)
    commands = None
    failures = 0
    if binary is not None:
        try:
            commands = cli_commands(binary.resolve(), root)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            print(f"CLI help check failed: {error}", file=sys.stderr)
            failures += 1
    else:
        print("CLI help check skipped: pass --binary or build Exsanguinate.", file=sys.stderr)
    files = list(markdown_files(root))
    readme = root / "README.md"
    links = examples = 0
    if not readme.is_file():
        print("README.md:1: missing public project README", file=sys.stderr)
        failures += 1
    anchor_cache = {}
    for file in files:
        errors, link_count, example_count = audit_document(root, file, commands, anchor_cache)
        links += link_count
        examples += example_count
        if file == readme:
            markdown, _ = document_parts(file.read_text(encoding="utf-8"))
            first_heading = next((match[1] for line in markdown.splitlines() if (match := ATX.match(line))), "")
            if not first_heading or first_heading.strip().rstrip("#").strip() != "Exsanguinate":
                errors.append((1, "public README title must be Exsanguinate"))
        for number, error in errors:
            print(f"{file.relative_to(root).as_posix()}:{number}: {error}", file=sys.stderr)
        failures += len(errors)
    summary = f"Checked {len(files)} Markdown files and {links} relative links"
    if commands is not None:
        summary += f" and {examples} command examples against --help"
    print(f"{summary}. {failures} failure(s).", flush=True)
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
