"""Compose the README's images from the recorded screens (R53.10).

Every screen is the CLI's own output, recorded by `scripts/media/capture.py` into
`docs/media/`. This script only sets it: the name, a line under it, and the screen in a
terminal's pane, wrapped at the pane's width and coloured by what a line starts with. It
changes no character of a screen. It writes:

    docs/images/social-preview.gif  1280x640, the pane playing the reel: the README's header
    docs/images/social-preview.png  the same on its first screen: Settings > Social preview
    docs/images/logo.svg            the mark alone
    docs/images/icon.png            the mark on the header's ground, square: a listing's icon
    plugins/valvur/icon.png         the same bytes: the plugin's manifest names a path inside it
    docs/images/media.json          the screens these were composed from, by SHA-256

On a Mac, for its Avenir Next and Menlo, with Pillow:

    uv run --with pillow python scripts/media/compose.py

Adapted from `tools/media/compose.py` in herdr-pager and llm-bar (the owner's own,
Apache-2.0), which compose theirs from their firmware's screens the same way.
"""

from __future__ import annotations

import hashlib
import json
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
MEDIA = REPO / "docs" / "media"
OUT = REPO / "docs" / "images"
#: The Claude Code plugin, whose manifest names its icon by a path inside the plugin.
PLUGIN = REPO / "plugins" / "valvur"

AVENIR = "/System/Library/Fonts/Avenir Next.ttc"
MENLO = "/System/Library/Fonts/Menlo.ttc"
AVENIR_BOLD, AVENIR_DEMI, AVENIR_MEDIUM = 0, 2, 5  # faces in the collection
MENLO_REGULAR, MENLO_BOLD = 0, 1

NAME = "valvur"
BESIDE = "the offline security scanner"
UNDER = "Seven scanners. One ranked report. Nothing leaves your machine."
TAGS = ["offline", "mcp", "claude-code", "kiro", "docker", "podman", "sarif", "sbom"]

#: The mark, in a square of 96: two chevrons, one above the other. A guard's stripes,
#: and the two v's of the name (the owner's pick of six, 2026-12-11).
MARK = (((15, 18), (48, 50), (81, 18)), ((15, 47), (48, 79), (81, 47)))
MARK_STROKE = 12
#: The mark's side in the header, and the gap between it and the name.
MARK_PX, MARK_GAP = 84, 22
#: The icon: its side, the part of it the mark's own square takes, and its corners'
#: radius as a part of the side. A directory may crop it to a circle.
ICON_PX, ICON_MARK, ICON_ROUND = 512, 0.70, 0.22

#: The reel, in order: (screen, milliseconds on the pane). The first is the still.
REEL = [("check", 5200), ("findings", 4200), ("gate", 4200), ("offline", 3600)]

W, H = 1280, 640
PANE_X, PANE_Y, PANE_PAD, MONO_PX = 80, 290, 30, 21
#: Columns of the pane: its width less its padding, in Menlo's advance at `MONO_PX`.
COLUMNS = 81
#: A wrapped line's later pieces start here, so a reader sees which line they belong to.
HANG = "   "

BG = (20, 18, 17)
PANEL = (27, 24, 22)
GLASS = (8, 7, 7)
EDGE = (52, 47, 44)
TEXT = (237, 228, 219)
MUTED = (150, 138, 128)
COLOURS = {
    "accent": (123, 216, 143),  # a terminal's green, lifted for a dark ground
    "bad": (240, 113, 103),
    "warn": (232, 176, 75),
    "out": (214, 205, 196),
    "dim": (104, 96, 89),
    "path": MUTED,
    "typed": TEXT,
}
#: What a line starts with, before its first colon, and the colour that word takes.
LABELS = {"exists": "accent", "near-miss": "warn", "nonexistent": "bad",
          "critical": "bad", "high": "warn"}


def wrap(line: str, columns: int = COLUMNS) -> list[str]:
    """The line as a pane that wide shows it: broken at spaces, later pieces hanging."""
    if len(line) <= columns:
        return [line]
    return textwrap.wrap(line, columns, subsequent_indent=HANG, break_on_hyphens=False)


def runs(line: str) -> list[tuple[str, str, bool]]:
    """One line of a screen as (text, colour, bold) runs. The runs joined are the line."""
    path, dollar, typed = line.partition(" $ ")
    if dollar and path.startswith("~/"):
        return [(path + " ", "path", False), ("$ ", "accent", True), (typed, "typed", True)]
    if line.lstrip().startswith("fingerprint:"):
        return [(line, "dim", False)]
    if line.startswith("gate: FAILED"):
        return [(line, "bad", True)]
    if line.startswith(("gate: passed", "left this machine: nothing")):
        return [(line, "accent", True)]
    word, colon, rest = line.partition(":")
    if colon and word in LABELS:
        return [(word, LABELS[word], True), (colon + rest, "out", False)]
    return [(line, "out", False)]


def pieces(text: str, columns: int = COLUMNS) -> list[list[tuple[str, str, bool]]]:
    """A screen as the pane's rows, each a list of runs. A line's colours are decided
    on the whole line and carried onto the pieces it wraps to."""
    rows = []
    for line in text.rstrip("\n").split("\n"):
        styles = [(colour, bold) for run, colour, bold in runs(line) for _ in run]
        at = 0
        for n, piece in enumerate(wrap(line, columns) or [""]):
            body = piece[len(HANG):] if n else piece
            while n and line[at:at + 1] == " ":  # the spaces the break took
                at += 1
            if not line.startswith(body, at):
                raise ValueError(f"a piece that is not its line's: {piece!r} of {line!r}")
            row: list[tuple[str, str, bool]] = [(HANG, "out", False)] if n else []
            for offset, char in enumerate(body):
                colour, bold = styles[at + offset]
                if row and row[-1][1:] == (colour, bold) and not (n and len(row) == 1):
                    row[-1] = (row[-1][0] + char, colour, bold)
                else:
                    row.append((char, colour, bold))
            at += len(body)
            rows.append(row)
    return rows


def digest(name: str) -> str:
    return hashlib.sha256((MEDIA / f"{name}.txt").read_bytes()).hexdigest()


def logo_svg() -> str:
    """The mark alone, as `docs/images/logo.svg`: the same strokes the header is drawn with."""
    accent = "#{:02X}{:02X}{:02X}".format(*COLOURS["accent"])
    paths = "".join(
        '<path d="M{} {} L{} {} L{} {}"/>'.format(*(n for point in chevron for n in point))
        for chevron in MARK)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" width="96" height="96" '
            'role="img" aria-label="valvur">\n'
            "<!-- Written by scripts/media/compose.py; do not edit by hand. -->\n"
            f'<g fill="none" stroke="{accent}" stroke-width="{MARK_STROKE}" '
            f'stroke-linecap="round" stroke-linejoin="round">{paths}</g>\n</svg>\n')


def manifest() -> dict:
    """What the images were composed from, by SHA-256: the mark and each screen of the
    reel; and the icon as written, which the listings name or carry."""
    return {"composed_by": "scripts/media/compose.py",
            "mark": hashlib.sha256(logo_svg().encode()).hexdigest(),
            "icon": hashlib.sha256((OUT / "icon.png").read_bytes()).hexdigest(),
            "screens": {name: digest(name) for name, _ in REEL}}


def placed(side: float) -> tuple[list[list[tuple[float, float]]], float]:
    """The mark's strokes in an icon of `side`, and half their width: the mark reduced
    to `ICON_MARK` of the square and set on its centre."""
    scale = ICON_MARK * side / 96
    xs = [x for chevron in MARK for x, _ in chevron]
    ys = [y for chevron in MARK for _, y in chevron]
    left = side / 2 - scale * (min(xs) + max(xs)) / 2
    top = side / 2 - scale * (min(ys) + max(ys)) / 2
    return ([[(left + scale * x, top + scale * y) for x, y in chevron] for chevron in MARK],
            MARK_STROKE * scale / 2)


def _font(path: str, size: int, index: int = 0):
    from PIL import ImageFont  # deferred: the tests read this module without Pillow

    return ImageFont.truetype(path, size, index=index)


def mark(side: int):
    """The mark at `side` pixels, drawn four times the size and reduced, so its round
    ends and joins are smooth."""
    from PIL import Image, ImageDraw  # deferred: the tests read this module without Pillow

    scale = 4 * side / 96
    image = Image.new("RGBA", (4 * side, 4 * side), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    half = MARK_STROKE * scale / 2
    for chevron in MARK:
        points = [(x * scale, y * scale) for x, y in chevron]
        draw.line(points, fill=COLOURS["accent"], width=round(2 * half), joint="curve")
        for x, y in points:
            draw.ellipse((x - half, y - half, x + half, y + half), fill=COLOURS["accent"])
    return image.resize((side, side), Image.Resampling.LANCZOS)


def icon(side: int = ICON_PX):
    """The icon: the mark on the header's ground, in a square with round corners. Drawn
    four times the size and reduced, as the mark is."""
    from PIL import Image, ImageDraw  # deferred: the tests read this module without Pillow

    big = 4 * side
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, big - 1, big - 1), radius=round(ICON_ROUND * big), fill=BG)
    chevrons, half = placed(big)
    for points in chevrons:
        draw.line(points, fill=COLOURS["accent"], width=round(2 * half), joint="curve")
        for x, y in points:
            draw.ellipse((x - half, y - half, x + half, y + half), fill=COLOURS["accent"])
    return image.resize((side, side), Image.Resampling.LANCZOS)


def pane(text: str, width: int, height: int):
    """A terminal's pane showing the screen from its first line; a screen longer than
    the pane runs off its lower edge, as the pane itself runs off the image's."""
    from PIL import Image, ImageDraw  # deferred: the tests read this module without Pillow

    faces = {False: _font(MENLO, MONO_PX, MENLO_REGULAR), True: _font(MENLO, MONO_PX, MENLO_BOLD)}
    image = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, width - 1, height + 40), radius=18, fill=GLASS,
                           outline=EDGE, width=2)
    advance = draw.textlength("M", font=faces[False])
    if int((width - 2 * PANE_PAD) // advance) != COLUMNS:
        raise SystemExit("the pane's width in Menlo's columns is no longer COLUMNS")
    y = 26
    for row in pieces(text):
        x = float(PANE_PAD)
        for run, colour, bold in row:
            draw.text((x, y), run, font=faces[bold], fill=COLOURS[colour])
            x += advance * len(run)
        y += round(MONO_PX * 1.5)
    return image


def frame(name: str):
    """The 1280x640 image, its pane showing screen `name`."""
    from PIL import Image, ImageDraw  # deferred: the tests read this module without Pillow

    image = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(image)
    title = _font(AVENIR, 92, AVENIR_BOLD)
    sign, left = mark(MARK_PX), 80 + MARK_PX + MARK_GAP
    image.paste(sign, (80, 52), sign)
    draw.text((left, 44), NAME, font=title, fill=TEXT)
    draw.text((left + draw.textlength(NAME, font=title) + 18, 90), BESIDE,
              font=_font(AVENIR, 34, AVENIR_DEMI), fill=COLOURS["accent"])
    draw.text((82, 160), UNDER, font=_font(AVENIR, 30, AVENIR_MEDIUM), fill=MUTED)
    small, x = _font(MENLO, 19), 80
    for tag in TAGS:
        wide = draw.textlength(tag, font=small) + 26
        draw.rounded_rectangle((x, 222, x + wide, 256), radius=17, fill=PANEL,
                               outline=COLOURS["accent"], width=2)
        draw.text((x + 13, 228), tag, font=small, fill=TEXT)
        x += wide + 12
    shown = pane((MEDIA / f"{name}.txt").read_text(encoding="utf-8"), W - 2 * PANE_X, H - PANE_Y)
    image.paste(shown, (PANE_X, PANE_Y), shown)
    return image


def main() -> int:
    from PIL import Image  # deferred: the tests read this module without Pillow

    OUT.mkdir(parents=True, exist_ok=True)
    frame(REEL[0][0]).save(OUT / "social-preview.png", optimize=True)
    frames = [frame(name).quantize(colors=256, method=Image.Quantize.MEDIANCUT,
                                   dither=Image.Dither.NONE) for name, _ in REEL]
    frames[0].save(OUT / "social-preview.gif", save_all=True, append_images=frames[1:],
                   duration=[ms for _, ms in REEL], loop=0, disposal=1, optimize=True)
    (OUT / "logo.svg").write_text(logo_svg(), encoding="utf-8")
    icon().save(OUT / "icon.png", optimize=True)
    (PLUGIN / "icon.png").write_bytes((OUT / "icon.png").read_bytes())
    (OUT / "media.json").write_text(json.dumps(manifest(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote social-preview.gif ({len(REEL)} screens, "
          f"{sum(ms for _, ms in REEL) / 1000:.1f} s), .png, logo.svg, icon.png and media.json "
          f"in {OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
