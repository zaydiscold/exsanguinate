"""Publish a GitHub-readable progress report and paired chart from the offline scorecard."""
import argparse
from collections import defaultdict
from html import escape
import json
from pathlib import Path
import sys

DOCS = Path(__file__).resolve().parents[1] / 'docs'


def paired_chart(data, version):
    """Each track compares the two implementations for one specific unit of work."""
    rows = [(x['task'], 'Java', x['blood_ms'], x['java_ms'])
            for x in data['archive_benchmarks'] if x['passes'] == 1]
    rows += [(x['arch'] + ' decode', 'C++', x['blood_ms'], x['cpp_ms'])
             for x in data['benchmarks'] if x['arch'] in ('x86-64', 'ARM64')]
    title = 'Earlier medians' if data.get('timing_sha256') else 'Median time'
    row_height = 210
    height = 78 + row_height * ((len(rows) + 1) // 2)
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="{height * 3 // 2}" '
        f'viewBox="0 0 800 {height}" role="img" aria-labelledby="title desc">',
        '<title id="title">Median time on matched workloads, in milliseconds</title>',
        '<desc id="desc">Each pair has its own scale. Shorter bars mean less time. '
        'The progress report lists all measurements.</desc>',
        '<defs><linearGradient id="blood"><stop stop-color="#f51230"/>'
        '<stop offset="1" stop-color="#ff7067"/></linearGradient></defs>',
        f'<rect width="800" height="{height}" fill="#0c0811"/>',
        '<g font-family="sans-serif" fill="#fff3e3" font-size="26">',
        '<path fill="#fff3e3" d="M24 21l11 7-5 20zM56 21l-11 7 5 20z"/>',
        '<path fill="#ff494e" d="M40 28C39 36 34 44 34 48a6 6 0 0 0 12 0C46 44 41 36 40 28Z"/>',
        f'<text x="74" y="49" font-size="32" font-weight="bold">{title}</text>',
        f'<text x="774" y="47" text-anchor="end" fill="#d6b9bb">Apple silicon · Ghidra {escape(version)}</text>',
        '<path d="M0 77H800" stroke="#a12a3c" stroke-width="2"/>',
        f'<path d="M400 78V{height}" stroke="#482535"/>',
    ]
    for i, (label, impl, blood, ref) in enumerate(rows):
        x = 26 + 400 * (i % 2)
        y = 78 + row_height * (i // 2)
        scale = 348 / max(blood, ref)
        delta = 100 * (1 - blood / ref)
        change = f'Blood took {abs(delta):.1f}% {"less" if delta >= 0 else "more"} time'
        if abs(delta) < 0.05:
            change = 'Same time to 0.1%'
        if i and i % 2 == 0:
            svg.append(f'<path d="M0 {y}H800" stroke="#482535"/>')
        svg.append(f'<g transform="translate({x} {y})">')
        svg.append(f'<text y="40" font-weight="bold" font-size="28">{escape(label)}</text>')
        for name, ms, color, fill, baseline in [
                ('Blood', blood, '#ff7067', 'url(#blood)', 84),
                ('Ghidra · ' + impl, ref, '#eee0d6', '#c7a6ab', 139)]:
            svg.extend([
                f'<g transform="translate(0 {baseline})" fill="{color}">',
                f'<text>{name}</text>',
                f'<text x="348" text-anchor="end" font-weight="bold">{ms:.2f} ms</text>',
                f'<rect y="10" width="{ms * scale:.2f}" height="9" fill="{fill}"/></g>',
            ])
        svg.append(f'<text y="192" fill="#d6b9bb" font-size="24">{change}</text></g>')
    return '\n'.join(svg + ['</g>', '</svg>', ''])


def native_chart(delta, reference):
    """Display mutually exclusive outcomes on a common scale."""
    before, after = delta['before'], delta['after']
    keys = ('passed', 'mismatched', 'skipped_checks')
    total = sum(after[k] for k in keys)
    if total <= 0 or total != sum(before[k] for k in keys) or not 0 <= reference <= total:
        raise ValueError("incompatible native C comparisons")
    rows = [('Earlier build', before), ('Exsanguinate', after),
            ('Ghidra C++', dict(passed=reference, mismatched=total-reference, skipped_checks=0))]
    colors = ('#ff565f', '#b38b9a', '#674454')
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="489" viewBox="0 0 800 326" '
        'role="img" aria-labelledby="title desc">',
        f'<title id="title">Native C output on {total} text checks</title>',
        f'<desc id="desc">Earlier build {before["passed"]} matches. Exsanguinate {after["passed"]} matches, '
        f'{after["mismatched"]} differences, {after["skipped_checks"]} skipped. Ghidra {reference} matches.</desc>',
        '<rect width="800" height="326" fill="#0c0811"/>',
        '<g fill="#fff3e3" font-family="sans-serif" font-size="23">',
        '<path fill="#fff3e3" d="M28 21l11 7-5 20zM56 21l-11 7 5 20z"/>',
        '<path fill="#ff494e" d="M40 28C39 36 34 44 34 48a6 6 0 0 0 12 0C46 44 41 36 40 28Z"/>',
        '<text x="74" y="49" font-size="30" font-weight="bold">Native C text</text>',
        f'<text x="774" y="48" text-anchor="end" fill="#ff8b80">+{delta["gained"]} matches · {delta["lost"]} lost</text>',
        '<path d="M0 75H800" stroke="#482535" stroke-width="2"/>',
    ]
    for i, (label, row) in enumerate(rows):
        y = 96 + i*59
        svg.append(f'<text x="26" y="{y+21}" font-weight="bold">{escape(label)}</text>')
        x = 208
        for color, key in zip(colors, keys):
            width = row[key] / total * 393
            if width:
                svg.append(f'<rect x="{x:.3f}" y="{y}" width="{width:.3f}" height="26" fill="{color}"/>')
                x += width
        svg.append(f'<text x="774" y="{y+21}" text-anchor="end">{row["passed"]} / {total}</text>')
    for x, color, label in zip((26, 251, 555), colors, ('Matched', 'Mismatched', 'Skipped')):
        svg.extend([f'<rect x="{x}" y="283" width="19" height="19" rx="3" fill="{color}"/>',
                    f'<text x="{x+30}" y="301" fill="#d6b9bb">{label}</text>'])
    return '\n'.join(svg + ['</g>', '</svg>', ''])


def report(data, inventory):
    modules = {x['path'].removeprefix('Ghidra/'): [] for x in inventory['modules']}
    groups = defaultdict(list)
    for gate in data['gates']:
        groups[gate['area']].append(gate)
        for key in gate.get('modules', []):
            modules[key].append(gate['label'])
    measured = sum(bool(rows) for rows in modules.values())
    timing_note = ('These are preserved measurements from the previous build. The new executable passed the same listing comparison on all twelve targets. '
                   if data.get('timing_sha256') else '')
    lines = ['# Port progress', '',
             f"**{data['date']}** · Ghidra {inventory['version']} reference · {data['binary_bytes']:,} byte executable",
             '', '[Build and try it](../README.md#build) · [Measurement notes](compatibility.md) · [Roadmap](../PLAN.md) · [Source data](results.json)', '',
             f"The {len(data['gates'])} checks below touch **{measured} of {len(modules)}** module directories in the [reference inventory](ghidra-inventory.json). A single check may touch multiple modules. Passing a sample tells us which behavior matched. It cannot measure the share of the whole application ported.", '',
             '[![Native C text comparison](assets/native-c.svg)](run/native-changes.json)', '',
             'See the [individual changes](run/native-changes.json), [same-input executions](run/roundtrip-core.json) and [full test log](run/verification-core.txt).', '',
             '## Time on matched inputs', '', '![Four paired timing comparisons](assets/performance.svg)', '',
             timing_note + 'Each pair has its own scale. Archive times include startup and file I/O for a pass through all 16 archives. Decode loops exclude loading. [Samples, peak memory and timing boundaries](compatibility.md#database-reports-and-type-extraction).', '',
             '| Workload | Blood | Ghidra | Time saved |', '|---|---:|---:|---:|']
    for row in data['archive_benchmarks'] + data['benchmarks']:
        if 'arch' in row:
            task, ref = row['arch'] + ' decode', row['cpp_ms']
        else:
            task = row['task'] + (' · 4 passes' if row['passes'] == 4 else ' · 1 pass')
            ref = row['java_ms']
        t = row['blood_ms']
        lines.append(f'| {task} | {t:.2f} ms | {ref:.2f} ms | {(1-t/ref)*100:.1f}% |')
    lines.extend(['', '## Checks by workflow', '',
                  'The rate belongs to that row’s input set. Some inputs are repeated across configurations. Counts include refusals where stated.'])
    for area, checks in groups.items():
        lines.extend(['', f'### {area}', '', '| Check | Matched | Rate | Scope |', '|---|---:|---:|---|'])
        for gate in checks:
            n, total = gate['passed'], gate['total']
            if not (0 <= n <= total and total > 0):
                raise ValueError(gate)
            note = gate.get('note', '').replace('|', '&#124;').replace('\n', ' ')
            lines.append(f"| {gate['label']} | {n:,} / {total:,} | {n/total:.1%} | {note} |")
    lines.extend(['', '## Module map', '', 'The list includes every installed module under Ghidra. A dash means that no check has been assigned to that module yet.', '',
                  '| Reference module | Recorded checks |', '|---|---|'])
    for path, labels in sorted(modules.items()):
        lines.append(f'| `{path}` | {", ".join(labels) or "—"} |')
    lines.extend(['', '## Build identity', '', f"Executable SHA-256 `{data['binary_sha256']}`", '',
                  f"Blood [development compiler](https://github.com/anomalyco/blood/commit/{data['compiler']})", '',
                  'Regenerate this page and the chart from the repository root with `python3 -I harness/progress.py`.', ''])
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='fail if a generated file is stale')
    args = parser.parse_args()
    data = json.loads((DOCS / 'results.json').read_text(encoding='utf8'))
    inventory = json.loads((DOCS / 'ghidra-inventory.json').read_text(encoding='utf8'))
    delta = json.loads((DOCS / 'run/native-changes.json').read_text(encoding='utf8'))
    pages = {'assets/native-c.svg': native_chart(delta, data['native_reference']),
             'progress.md': report(data, inventory),
             'assets/performance.svg': paired_chart(data, inventory['version'])}
    for name, content in pages.items():
        path = DOCS / name
        if args.check:
            if not path.exists() or path.read_bytes() != content.encode('utf8'):
                sys.exit(f'Stale {name}. Run python3 -I harness/progress.py')
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode('utf8'))


if __name__ == '__main__':
    main()
