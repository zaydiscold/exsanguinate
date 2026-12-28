# Exsanguinate artwork

[![Exsanguinate in rough red ink on black, filled up to the last two letters.](assets/social.png)](assets/social.png)

The name is a progress bar. It fills with blood as far as the port has got: 140 of 158 test functions print the same C as Ghidra, so the red stops partway through the T. The drop fills to the same level.

- [README banner](assets/hero.svg), 1280 × 400
- [Progress by stage](assets/port.svg)
- [Drop](assets/emblem.svg), 512 × 512
- [Social card](assets/social.png), 1280 × 640

## Colors

| Color | Hex | Use |
|---|---|---|
| Ink | `#090909` | Background |
| Blood | `#dc1f3a` | Everything that is done |
| Dry | `#3a1118` | Everything that is not |
| Bone | `#f2ece6` | Text |
| Ash | `#8d8583` | Quiet text, and Ghidra's bars |

Letters are [Anton](https://fonts.google.com/specimen/Anton) and [IBM Plex Mono](https://fonts.google.com/specimen/IBM+Plex+Mono), both under the SIL Open Font License. They are drawn as outlines, so the images need no fonts.

## Redraw them

Update the counts in [port-stages.json](run/port-stages.json), then run this from the repository root. It needs `fonttools`.

```sh
python3 harness/art.py Anton-Regular.ttf IBMPlexMono-Medium.ttf
```

It also writes `docs/assets/social.svg`. Open that in a browser at 1280 × 640 and save a screenshot as `social.png`.
