"""Draw the README banner, emblem and progress chart from the recorded progress.

usage: python3 -I harness/art.py ANTON.ttf IBMPLEXMONO.ttf

Letters become outlines, so the images need no fonts. Both fonts are free (SIL OFL) on Google Fonts. The banner fills with
blood as far as the port has got: the share of test functions whose C is byte-identical to Ghidra's.
"""
import json
from pathlib import Path
import sys

from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

DOCS = Path(__file__).resolve().parents[1] / 'docs'
INK, BLOOD, BONE, ASH, DRY = '#090909', '#dc1f3a', '#f2ece6', '#8d8583', '#3a1118'


class Type:
    def __init__(self, path):
        self.font = TTFont(path)
        self.glyphs, self.map = self.font.getGlyphSet(), self.font.getBestCmap()
        self.em = self.font['head'].unitsPerEm

    def draw(self, text, x, y, size, track=0.0, anchor='start'):
        """Path data for TEXT with its baseline at (X, Y), and the width it takes."""
        k = size / self.em
        width = sum(self.glyphs[self.map[ord(c)]].width * k + track for c in text) - track
        x -= {'start': 0, 'middle': width / 2, 'end': width}[anchor]
        out = []
        for c in text:
            g = self.glyphs[self.map[ord(c)]]
            pen = SVGPathPen(self.glyphs, ntos=lambda v: f'{v:.1f}'.rstrip('0').rstrip('.'))
            g.draw(TransformPen(pen, (k, 0, 0, -k, x, y)))
            out.append(pen.getCommands())
            x += g.width * k + track
        return ''.join(out), width

    def bounds(self, c):
        pen = BoundsPen(self.glyphs)
        self.glyphs[self.map[ord(c)]].draw(pen)
        return pen.bounds


def ink(name, scale, grain):
    return (f'<filter id="{name}" x="-3%" y="-6%" width="106%" height="112%" color-interpolation-filters="sRGB">'
            f'<feTurbulence type="fractalNoise" baseFrequency="{grain}" numOctaves="2" seed="13" result="n"/>'
            f'<feDisplacementMap in="SourceGraphic" in2="n" scale="{scale}" xChannelSelector="R" yChannelSelector="G"/></filter>')


def banner(big, mono, done, total, width=1280, height=400, top=0):
    """The name, filled from the left by the finished share."""
    word = 'EXSANGUINATE'
    left, right = 48, width - 48
    probe = big.draw(word, 0, 0, 100, 1)[1]
    size = 100 * (right - left) / probe
    base = top + 268
    d, w = big.draw(word, left, base, size, size / 100)
    cap = big.bounds('E')[3] * size / big.em
    front = left + (right - left) * done / total
    # The liquid's edge leans and wobbles a little instead of being cut straight.
    y0, y1 = base - cap - 30, base + 30
    step = (y1 - y0) / 4
    edge = f'M0 {y0:.1f}H{front + 9:.1f}' + ''.join(
        f'q{(-14, 13, -15, 10)[i]} {step / 2:.1f} {(-3, -6, -2, -5)[i]} {step:.1f}' for i in range(4)) + 'H0Z'
    line = base + 74
    parts = [('a ', 0), ('GHIDRA REWRITE', 1), (' in ', 0), ('BLOOD', 1), ('. ', 0), (f'{done} OF {total}', 1),
             (' functions drained, byte for byte.', 0)]
    text, strips, cuts, x, s = [], [], [], left, 27
    for t, hot in parts:
        p, w = mono.draw(t, x, line, s)
        (cuts if hot else text).append(p)
        if hot:
            strips.append(f'<rect x="{x - 8:.1f}" y="{line - s:.1f}" width="{w + 16:.1f}" height="{s * 1.36:.1f}"/>')
        x += w
    assert x < width - 40, x
    return '\n'.join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" '
        'aria-labelledby="title desc">', '<title id="title">Exsanguinate</title>',
        f'<desc id="desc">A Ghidra rewrite in Blood. The name is filled with red up to {done} of {total}, the share of test '
        'functions whose C matches Ghidra byte for byte.</desc>',
        '<defs>', ink('ink', 7, '0.02 0.026'), ink('strip', 4, '0.05 0.08'), f'<clipPath id="full"><path d="{edge}"/></clipPath>',
        f'<path id="name" d="{d}"/></defs>',
        f'<rect width="{width}" height="{height}" fill="{INK}"/>',
        f'<g filter="url(#ink)"><use href="#name" fill="{DRY}"/><g clip-path="url(#full)"><use href="#name" fill="{BLOOD}"/></g></g>',
        f'<g filter="url(#strip)" fill="{BLOOD}">{"".join(strips)}</g>',
        f'<path fill="{BONE}" d="{"".join(text)}"/>', f'<path fill="{INK}" d="{"".join(cuts)}"/>', '</svg>', ''])


def emblem(done, total):
    """A drop filled to the same level as the name."""
    top, bottom = 62, 454
    level = bottom - (bottom - top) * done / total
    drop = 'M256 62C284 126 392 226 392 318A136 136 0 0 1 120 318C120 226 228 126 256 62Z'
    return '\n'.join([
        '<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512" role="img" aria-labelledby="title">',
        '<title id="title">A drop of blood, nearly full</title>',
        f'<defs>{ink("ink", 12, "0.011 0.014")}<clipPath id="full"><path d="M0 {level:.1f}H512V512H0Z"/></clipPath></defs>',
        f'<rect width="512" height="512" rx="96" fill="{INK}"/>',
        f'<g filter="url(#ink)"><path fill="{DRY}" d="{drop}"/><path fill="{BLOOD}" clip-path="url(#full)" d="{drop}"/></g>', '</svg>', ''])


def chart(big, mono, rows):
    """One bar per stage, in the order the program runs them."""
    width, pitch, head = 1280, 74, 118
    height = head + pitch * len(rows) + 14
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" '
           'aria-labelledby="title desc">', '<title id="title">How much of the port matches Ghidra, by stage</title>',
           '<desc id="desc">' + ' '.join(f'{r["stage"]}: {r["done"]} of {r["total"]}.' for r in rows) + '</desc>',
           '<defs>' + ink('ink', 5, '0.03 0.06') + '</defs>', f'<rect width="{width}" height="{height}" fill="{INK}"/>']
    svg.append(f'<path fill="{BLOOD}" filter="url(#ink)" d="{big.draw("HOW MUCH IS DRAINED", 48, 76, 50, 1)[0]}"/>')
    svg.append(f'<path fill="{ASH}" d="{mono.draw("same answer as Ghidra, stage by stage", width - 48, 74, 21, 0, "end")[0]}"/>')
    x, full = 560, 430
    for i, r in enumerate(rows):
        y = head + i * pitch
        share = r['done'] / r['total']
        svg.append(f'<path fill="{BONE}" d="{mono.draw(r["stage"], 48, y + 33, 25)[0]}"/>')
        svg.append(f'<g filter="url(#ink)"><rect x="{x}" y="{y + 6}" width="{full}" height="38" fill="{DRY}"/>'
                   f'<rect x="{x}" y="{y + 6}" width="{full * share:.1f}" height="38" fill="{BLOOD}"/></g>')
        whole = 100 if share == 1 else min(99, round(share * 100))
        svg.append(f'<path fill="{BONE}" d="{mono.draw(f"{whole}%", x + full + 92, y + 34, 27, 0, "end")[0]}"/>')
        svg.append(f'<path fill="{ASH}" d="{mono.draw(f"{r['done']}/{r['total']}", width - 48, y + 33, 21, 0, "end")[0]}"/>')
    return '\n'.join(svg + ['</svg>', ''])


def main():
    big, mono = Type(sys.argv[1]), Type(sys.argv[2])
    rows = json.loads((DOCS / 'run/port-stages.json').read_text())['stages']
    final = next(r for r in rows if r.get('banner'))
    out = DOCS / 'assets'
    (out / 'hero.svg').write_text(banner(big, mono, final['done'], final['total']))
    (out / 'social.svg').write_text(banner(big, mono, final['done'], final['total'], height=640, top=116))
    (out / 'emblem.svg').write_text(emblem(final['done'], final['total']))
    (out / 'port.svg').write_text(chart(big, mono, rows))


if __name__ == '__main__':
    main()
