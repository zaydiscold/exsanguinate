# Exsanguinate artwork

[![Exsanguinate under a bat and blood moon. A Ghidra rewrite in Blood.](assets/social.png)](assets/social.png)

<img src="assets/emblem.svg" align="right" width="76" height="76" alt="Bat emblem with ivory fangs and a red drop">

The outer E’s flare like the tips of the wings. At smaller sizes, the wings fold in. The timing chart keeps just the fangs and the drop.

- [README banner](assets/hero.svg) · 1440 × 518
- [Square emblem](assets/emblem.svg) · 512 × 512
- [Social card](assets/social.png) · 1280 × 640

## Color and lettering

| Color | Hex | Use |
|---|---|---|
| Ink | `#0C0811` | Background and silhouette |
| Bone | `#FFF3E3` | Light text and fangs |
| Arterial red | `#F51230` | Moon, drop and bar fills |
| Coral | `#FF7067` | Blood labels on ink |
| Rose ash | `#D6B9BB` | Supporting text on ink |

The wordmark and caption are drawn as paths. Edit the `wordmark` and `social-caption` groups in the banner to change their outlines. The [C output comparison](assets/native-c.svg) and the [timing chart](assets/performance.svg) use plain SVG text so each measurement has a readable label. Keep both the numbers and the implementation names visible when the colors change.

## Reproduce the images

The banner and social card share a single SVG. The taller crop shows more sky and reveals the caption “A GHIDRA REWRITE IN BLOOD.”

<details>
<summary>Export the social card as a PNG</summary>

Run this from the repository root in a POSIX shell with Python 3. If needed, install Playwright in a virtual environment with `python3 -m pip install playwright`. The script replaces only `docs/assets/social.png`.

The script uses Playwright’s Chromium or an installed Google Chrome. If neither is available, run `python3 -m playwright install chromium`. Use `CHROMIUM` to specify a browser executable. Use the same browser build for byte-for-byte comparisons, since edge smoothing varies across builds.

```sh
python3 - <<'PY'
import os
from pathlib import Path
from xml.etree import ElementTree
from playwright.sync_api import sync_playwright

assets = Path("docs/assets")
ElementTree.register_namespace("", "http://www.w3.org/2000/svg")
drawing = ElementTree.parse(assets / "hero.svg").getroot()
drawing.attrib.update(width="1280", height="640", viewBox="0 -81 1440 720")
with sync_playwright() as playwright:
    chromium = playwright.chromium
    executable = os.environ.get("CHROMIUM")
    bundled = Path(chromium.executable_path).is_file()
    channel = None if executable or bundled else "chrome"
    browser = chromium.launch(channel=channel, executable_path=executable)
    page = browser.new_page(offline=True, viewport={"width": 1280, "height": 640})
    page.set_content('<style>body{margin:0}svg{display:block}</style>' +
                     ElementTree.tostring(drawing, encoding="unicode"))
    page.screenshot(path=assets / "social.png")
    browser.close()
PY
```

</details>

Run `python3 -I harness/progress.py` to regenerate the chart and its [data table](progress.md#time-on-matched-inputs). Run `python3 -I harness/progress.py --check` to check that both still match the recorded results.
