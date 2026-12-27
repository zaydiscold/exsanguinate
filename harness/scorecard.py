"""Render a self-contained Exsanguinate scorecard from inventory and measured checks."""
import argparse
from html import escape
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

STYLE = """
*{box-sizing:border-box}
:root{--ink:#132c3d;--muted:#506679;--line:#d5e0e7;--teal:#087565;--amber:#995000}
body{margin:0;background:#f3f6f9;color:var(--ink);font:15px/1.5 system-ui,sans-serif;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
main,nav{width:min(1220px,94%);margin:auto}
header{background:var(--ink);color:white}
nav,.row,.tools{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
nav{padding:17px 0}
nav strong{border-left:4px solid #ef776d;padding-left:10px;font-size:21px;letter-spacing:-.6px;margin-right:auto}
a{color:inherit;text-decoration:none}
nav a{color:#cfe3ec;font-size:14px}
nav a:last-child{background:#b1f0df;color:var(--ink);padding:7px 12px;border-radius:6px;font-weight:650}
a:hover{text-decoration:underline}
main{padding:32px 0 60px}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(29px,4vw,43px);letter-spacing:-.04em;line-height:1.2;margin:5px 0 9px}
h2{font-size:21px;letter-spacing:-.025em}
h3{font-size:16px}
small,p,li{color:var(--muted)}
small{display:block;font-size:13px}
.tag,.area{font:700 12px/1.5 ui-monospace,monospace;text-transform:uppercase;letter-spacing:.075em;color:var(--teal)}
.split{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(340px,1fr);gap:18px;margin-top:24px;align-items:start}
section{border-radius:12px;border:1px solid var(--line);background:white;padding:22px;box-shadow:0 2px 5px #132c3d05}
section+section,#map{margin-top:18px}
section>small{margin-top:4px}
.row{justify-content:space-between}
.gate,.timing,.branch{border-top:1px solid var(--line);margin-top:15px;padding-top:15px}
.gate h3{margin:2px 0 7px}
.gate small{margin-top:7px}
.rate{font-weight:700;color:var(--teal)}
.partial .rate,.partial .area,#gaps .tag{color:var(--amber)}
.track{height:7px;background:#e8eff3;border-radius:5px;overflow:hidden}
.track i{height:100%;display:block;background:var(--teal)}
.partial i{background:#d8892f}
.bar{display:grid;grid-template-columns:50px 1fr 92px;gap:8px;align-items:center;font-size:13px;margin:7px 0}
.bar b{text-align:right}
.bar .track{height:12px}
.cpp i{background:#647e96}
ul{margin:12px 0 0;padding-left:18px}
li+li{margin-top:7px}
li::marker{color:#d8892f}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);background:#edf4f7;border-radius:8px;margin:18px 0}
.kpis div{padding:14px 18px}
.kpis b{display:block;font-size:25px;letter-spacing:-.04em}
.tools{gap:6px}
button,input{font:inherit;font-size:14px;border-radius:6px;border:1px solid #c6d5df;padding:7px 11px;color:inherit;background:white}
input{flex:1;min-width:min(210px,100%)}
button,summary{cursor:pointer}
button:hover,summary:hover{background:#edf4f7}
button[aria-pressed=true]{color:white;background:var(--ink);border-color:var(--ink)}
:focus-visible{outline:3px solid #1488bd;outline-offset:2px}
#count{margin:12px 0}
.branch{display:grid;grid-template-columns:145px 1fr;gap:14px}
.modules{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(175px,100%),1fr));gap:6px;align-items:start;border-left:2px solid #a8cfc9;padding-left:14px}
details{font-size:13px;border-radius:5px;border:1px solid var(--line)}
summary{font-weight:600;padding:8px}
summary small{display:inline;margin-left:10px;color:var(--muted);font-weight:500}
details a{display:block;color:var(--teal);padding:4px 8px;text-decoration:underline}
.gate:target{background:#edf8f6;outline:4px solid #edf8f6}
#measured{flex:0 0 auto;min-width:0;accent-color:var(--teal)}
label{font-size:14px}
details[open]{grid-column:1/-1;background:#f4fbfa;border-color:#8bbcb4}
details p{padding:0 8px 9px}
code{display:block;color:var(--teal);margin-bottom:6px}
footer{margin-top:16px}
[hidden]{display:none!important}
@media(max-width:850px){.split,.branch{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,1fr)}section{padding:15px}nav strong{width:100%}}
"""

SCRIPT = """
const search = document.querySelector('#search');
const filters = document.querySelectorAll('[data-filter]');
const measured = document.querySelector('#measured');
let area = '';
function update() {
  const term = search.value.trim().toLowerCase();
  let count = 0;
  for (const group of document.querySelectorAll('.branch')) {
    let visible = 0;
    for (const item of group.querySelectorAll('details')) {
      item.hidden = (area && group.dataset.area !== area) ||
                    (measured.checked && !item.querySelector('a')) ||
                    !item.textContent.toLowerCase().includes(term);
      if (!item.hidden) visible++;
    }
    group.hidden = visible === 0;
    group.querySelector('span').textContent = visible;
    count += visible;
  }
  document.querySelector('#count').textContent = count ?
    count + (count === 1 ? ' module' : ' modules') + ' shown · Select a module for its files' :
    'No matching modules. Clear the search or select All.';
}
for (const button of filters) {
  button.addEventListener('click', () => {
    area = button.dataset.filter;
    for (const option of filters) option.setAttribute('aria-pressed', String(option === button));
    update();
  });
}
search.addEventListener('input', update);
measured.addEventListener('change', update);
update();
"""


def bar(percent):
    return f'<div class="track"><i style="width:{percent:.6f}%"></i></div>'


def check(gate, index):
    passed, total = gate['passed'], gate['total']
    if not (isinstance(passed, int) and isinstance(total, int) and 0 <= passed <= total):
        raise ValueError(f"Invalid counts for {gate['label']}")
    percent = passed * 100 / total if total else 0
    rate = f'{percent:.1f}%' if total else 'Untested'
    if passed < total and rate == '100.0%':
        rate = '&gt;99.9%'
    if passed and rate == '0.0%':
        rate = '&lt;0.1%'
    state = 'full' if total and passed == total else 'partial'
    note = ' · '.join(escape(gate[k]) for k in ('note', 'owner') if gate.get(k))
    return f"""<article id="gate-{index}" class="gate {state}">
    <div class="row"><span class="area">{escape(gate['area'])}</span>
    <b>{passed:,} / {total:,} &nbsp; <span class="rate">{rate}</span></b></div>
    <h3>{escape(gate['label'])}</h3>{bar(percent)}<small>{note}</small></article>"""


def timing(run):
    blood, cpp = run['blood_ms'], run['cpp_ms']
    if not all(math.isfinite(t) and t > 0 for t in (blood, cpp)):
        raise ValueError('Expected positive, finite decode times')
    delta = 100 * (blood - cpp) / cpp
    change = f'{abs(delta):.1f}% {"less" if delta < 0 else "more"} time' if delta else 'Equal time'
    color = 'var(--amber)' if delta > 0 else 'var(--teal)'
    scale = max(blood, cpp)
    memory = ''
    if 'blood_rss' in run and 'cpp_rss' in run:
        memory = (f"<small>Peak RSS · Blood {run['blood_rss'] / 1048576:.1f} MiB"
                  f" · C++ {run['cpp_rss'] / 1048576:.1f} MiB</small>")
    return f"""<article class="timing">
    <div class="row"><h3>{escape(run['arch'])}</h3><b style="color:{color}">{change}</b></div>
    <div class="bar">Blood {bar(100 * blood / scale)}<b>{blood:,.2f} ms</b></div>
    <div class="bar cpp">C++ {bar(100 * cpp / scale)}<b>{cpp:,.2f} ms</b></div>
    <small>{run['instructions']:,} instructions · {run['ops']:,} p-code operations</small>{memory}</article>"""


def module(item, references):
    metrics = [('files', 'files'), ('runtime_files', 'runtime files'), ('jars', 'JARs'),
               ('java_files', 'Java files'), ('cpp_files', 'C++ files'),
               ('sleigh_files', 'SLEIGH sources'), ('sla', 'compiled SLA files'),
               ('gdt', 'type archives')]
    facts = [f"{item['bytes']:,} bytes"]
    facts.extend(f'{item[key]:,} {name}' for key, name in metrics if item[key])
    links = ''.join(f'<a href="#gate-{index}">{escape(label)}</a>' for index, label in references)
    if links:
        status = 'Related checks'
    elif item['area'] == 'Processors' and item['sla']:
        status = 'External processor data'
    else:
        status = 'No linked check'
    return f"""<details><summary>{escape(item['module'])}<small>{status}</small></summary>
    {links}<p><code>{escape(item['path'])}</code>{' · '.join(facts)}</p></details>"""


def inventory(data, gates):
    evidence = {m['path']: [] for m in data['modules']}
    for i, g in enumerate(gates):
        for key in g.get('modules', []):
            path = 'Ghidra/' + key
            if path not in evidence:
                raise ValueError(f'Unknown Ghidra module {key}')
            evidence[path].append((i, g['label']))
    totals = data['totals']
    metrics = [('modules', 'Modules'), ('files', 'Physical files'), ('java_files', 'Java files'),
               ('cpp_files', 'C++ files'), ('sla', 'Compiled SLA files')]
    stats = ''.join(f'<div><b>{totals[key]:,}</b><small>{name}</small></div>' for key, name in metrics)
    buttons = ['<button data-filter="" aria-pressed="true">All</button>']
    groups = []
    for area in data['areas']:
        name = escape(area['area'])
        rows = [module(m, evidence[m["path"]]) for m in data['modules'] if m['area'] == area['area']]
        if len(rows) != area['modules']:
            raise ValueError(f'Inconsistent inventory for {name}')
        buttons.append(f'<button data-filter="{name}" aria-pressed="false">{name}</button>')
        groups.append(f"""<div class="branch" data-area="{name}">
        <div><h3>{name}</h3><small><span>{len(rows)}</span> / {len(rows)} shown</small></div>
        <div class="modules">{''.join(rows)}</div></div>""")
    return f"""<section id="map"><h2>Ghidra {escape(data['version'])} module map</h2>
    <small>Expand a module to see related workflow checks. These links cover individual behaviors. A module can have passing checks and large areas still missing.</small>
    <div class="kpis">{stats}</div><div class="tools">
    <input id="search" type="search" placeholder="Find modules or workflows" aria-label="Find modules or workflows">
    <label><input id="measured" type="checkbox"> With checks</label>
    {''.join(buttons)}</div><small id="count" role="status"></small>{''.join(groups)}</section>
    <footer><details><summary>Inventory scope and counting rules</summary>
    {''.join('<p>' + escape(v) + '</p>' for v in data['definitions'].values())}</details></footer>"""


def render(data, results, collection=False):
    manager = '<a href="collection/index.html">Project manager ↗</a>' if collection else ''
    gates = ''.join(check(g, i) for i, g in enumerate(results['gates'])) or '<p>No checks recorded.</p>'
    speeds = ''.join(map(timing, results['benchmarks'])) or '<p>No timings recorded.</p>'
    gaps = ''.join(f'<li>{escape(gap)}</li>' for gap in results['remaining'])
    size = ''
    if 'binary_bytes' in results:
        size = (f"<p>Executable · {results['binary_bytes']:,} bytes on Apple silicon."
                " Ghidra processor data and type archives are separate.</p>")
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exsanguinate · Ghidra port scorecard</title><style>{STYLE}</style>
<body><header><nav><strong>Exsanguinate</strong><a href="#checks">Checks</a>
<a href="#speed">Timing</a><a href="#map">Module map</a><a href="workbench.html">Open workbench ↗</a>
</nav></header><main><div class="tag">Blood / Ghidra {escape(data['version'])} · {escape(results['date'])}</div>
<h1>Ghidra port scorecard</h1>
<p>Each check measures a specific task. The suites use different inputs and cannot establish overall parity.</p>{size}
<section><h2>Explore the local build</h2><div class="tools">
{manager}<a href="workbench.html">ARM64 workbench ↗</a><a href="edited.html">Saved edits ↗</a>
<a href="comparison.json">Version comparison ↗</a><a href="types.html">C type archive ↗</a>
<a href="riscv.html">RISC-V listing ↗</a></div></section>
<div class="split"><section id="checks"><h2>Verification</h2>
<small>Passed / tested · Pass rates apply only to the cases shown.</small>{gates}</section>
<aside><section id="speed"><h2>SLEIGH decode time</h2>
<small>Both builds use profile-guided optimization. Medians of ten alternating pairs on the same input. Lower is better. Each architecture has its own scale.</small>
{speeds}<small>The timed loop decodes instructions, formats assembly and emits raw p-code. It excludes loading, program analysis and decompilation. RSS is the median whole-process peak across the same runs.</small></section>
<section id="gaps"><div class="tag">Open work</div><h2>Remaining gaps</h2>
<ul>{gaps or '<li>No gaps listed in this snapshot.</li>'}</ul></section></aside></div>
{inventory(data, results['gates'])}</main><script>{SCRIPT}</script></body></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', type=Path, default=ROOT / 'docs/ghidra-inventory.json')
    parser.add_argument('--results', type=Path, default=ROOT / 'docs/results.json')
    parser.add_argument('--output', type=Path, default=ROOT / 'build/scorecard.html')
    args = parser.parse_args()
    html = render(json.loads(args.inventory.read_text(encoding='utf-8')),
                  json.loads(args.results.read_text(encoding='utf-8')),
                  (args.output.parent / 'collection/index.html').is_file())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(html, encoding='utf-8')
    print(args.output)


if __name__ == '__main__':
    main()
