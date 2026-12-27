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
    height = 114 + 64 * len(rows)
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="940" height="{height}" viewBox="0 0 940 {height}" role="img" aria-labelledby="title desc">',
           '<title id="title">Median elapsed time on matching workloads</title>',
           '<desc id="desc">Each pair has its own scale. See the progress report for the underlying numbers.</desc>',
           f'<rect width="940" height="{height}" rx="14" fill="#132c3d"/>',
           '<g font-family="Helvetica, Arial, sans-serif" fill="#f2f8fb">',
           '<path fill="#f27b72" d="M28 23h5v26h-5z"/>',
           '<text x="46" y="44" font-size="23" font-weight="bold">Matched workloads</text>',
           '<g font-size="15" fill="#c4d6e1">',
           f'<text x="915" y="42" text-anchor="end">Apple silicon  ·  Ghidra {escape(version)}  ·  Median time in ms</text>',
           '<text x="28" y="78">Workload</text><text x="341" y="78" text-anchor="end" fill="#8ce2cb">Blood</text>',
           '<text x="772" y="78" text-anchor="end">Ghidra</text><text x="914" y="78" text-anchor="end">Time saved</text></g>']
    for i, (label, impl, blood, ref) in enumerate(rows):
        y = 119 + i * 64
        size = 252 / max(blood, ref)
        color = '#8ce2cb' if blood <= ref else '#ffac8d'
        svg.extend([f'<g transform="translate(0 {y})" font-size="18">',
                    '<path d="M28 -25H914" stroke="#305062"/>',
                    f'<text x="28" y="11">{escape(label)}</text>',
                    f'<text x="341" y="11" text-anchor="end" fill="#8ce2cb">{blood:.2f}</text>',
                    f'<rect x="366" y="-10" width="{blood*size:.2f}" height="10" rx="3" fill="#8ce2cb"/>',
                    f'<rect x="366" y="7" width="{ref*size:.2f}" height="10" rx="3" fill="#9eb5ca"/>',
                    f'<text x="772" y="11" text-anchor="end" fill="#c4d6e1">{ref:.2f}  ·  {impl}</text>',
                    f'<text x="914" y="11" text-anchor="end" font-weight="bold" fill="{color}">{100*(1-blood/ref):.1f}%</text></g>'])
    return '\n'.join(svg + ['</g>', '</svg>', ''])


def report(data, inventory):
    modules = {x['path'].removeprefix('Ghidra/'): [] for x in inventory['modules']}
    groups = defaultdict(list)
    for gate in data['gates']:
        groups[gate['area']].append(gate)
        for key in gate.get('modules', []):
            modules[key].append(gate['label'])
    measured = sum(bool(rows) for rows in modules.values())
    lines = ['# Port progress', '',
             f"**{data['date']}** · Ghidra {inventory['version']} reference · {data['binary_bytes']:,} byte executable",
             '', '[Build and try it](../README.md#build) · [Measurement notes](compatibility.md) · [Roadmap](../PLAN.md) · [Source data](results.json)', '',
             f"The {len(data['gates'])} checks below touch **{measured} of {len(modules)}** module directories in the [reference inventory](ghidra-inventory.json). A single check may touch multiple modules. Passing a sample tells us which behavior matched. It cannot measure the share of the whole application ported.", '',
             '## Time on matched inputs', '', '![Four paired timing comparisons](assets/performance.svg)', '',
             'Each pair has its own scale. Archive times include startup and file I/O for a pass through all 16 archives. Decode loops exclude loading. [Samples, peak memory and timing boundaries](compatibility.md#database-reports-and-type-extraction).', '',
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
    pages = {'progress.md': report(data, inventory),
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
