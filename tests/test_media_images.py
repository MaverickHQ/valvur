"""R53.10: the README's images are composed from the recorded screens, and say so.

`scripts/media/compose.py` sets the screens under `docs/media/` as the README's header
and GitHub's social preview. It needs Pillow and a Mac's fonts, so it is run by hand and
its images are committed; these tests need neither. They hold the images to GitHub's
sizes, to the screens as committed, and the setting to changing no character.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MEDIA = REPO / "docs" / "media"
IMAGES = REPO / "docs" / "images"
#: The README's first screen, in lines: what a reader sees before scrolling.
FIRST_SCREEN = 24


def _load(name: str):
    spec = importlib.util.spec_from_file_location(
        f"media_{name}", REPO / "scripts" / "media" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules[spec.name] = module  # type: ignore[union-attr]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def _text(row) -> str:
    return "".join(run for run, _, _ in row)


def test_a_line_wider_than_the_pane_wraps_at_a_space_and_loses_no_character():
    compose = _load("compose")
    line = ("near-miss: pip reqeusts — one character from the far more popular 'requests', "
            "and not on PyPI (per the index built 2026-12-10)")

    rows = compose.pieces(line + "\n", columns=60)

    assert len(rows) == 3 and all(len(_text(row)) <= 60 for row in rows)
    assert [_text(row)[:3] for row in rows[1:]] == [compose.HANG] * 2
    assert " ".join(_text(row).strip() for row in rows) == line


def test_a_line_s_colour_is_decided_on_the_whole_line_and_carried_onto_its_pieces():
    compose = _load("compose")

    rows = compose.pieces("nonexistent: pip aws-helper-sdk — not on PyPI, almost certainly "
                          "hallucinated\n   fingerprint: 70e4fe5eb1cdf369\n", columns=40)

    assert rows[0][0] == ("nonexistent", "bad", True)
    assert {colour for row in rows[:-1] for _, colour, _ in row[1:]} == {"out"}
    assert rows[-1] == [("   fingerprint: 70e4fe5eb1cdf369", "dim", False)]


def test_a_prompt_is_the_path_the_dollar_and_the_command_as_typed():
    compose = _load("compose")

    assert compose.runs("~/acceptance-8 $ valvur scan .") == [
        ("~/acceptance-8 ", "path", False), ("$ ", "accent", True),
        ("valvur scan .", "typed", True)]


def test_every_committed_screen_is_set_whole():
    """Whatever the colours and the wrapping, the pane's rows hold the screen's own
    characters in order, and nothing else but the hanging indent."""
    compose = _load("compose")
    for name, _ in compose.REEL:
        text = (MEDIA / f"{name}.txt").read_text(encoding="utf-8")
        rows = compose.pieces(text)

        assert "".join("".join(_text(row).split()) for row in rows) == "".join(text.split()), name
        assert all(len(_text(row)) <= compose.COLUMNS for row in rows), name


def test_the_reel_plays_every_recorded_screen_and_the_first_is_the_check():
    compose, capture = _load("compose"), _load("capture")

    assert [name for name, _ in compose.REEL] == list(capture.SCREENS)
    assert compose.REEL[0][0] == "check"


def test_the_images_were_composed_from_the_screens_as_committed():
    """A screen recorded again without the images composed again would leave the README
    showing the old one: the manifest names what the images were made from."""
    compose = _load("compose")
    recorded = json.loads((IMAGES / "media.json").read_text(encoding="utf-8"))

    assert recorded == compose.manifest()
    assert recorded["screens"] == {
        name: hashlib.sha256((MEDIA / f"{name}.txt").read_bytes()).hexdigest()
        for name, _ in compose.REEL}


def test_the_social_preview_is_github_s_size_and_under_its_limit():
    """GitHub shows a social preview at 1280 by 640 and refuses one over 1 MB."""
    png = IMAGES / "social-preview.png"
    head = png.read_bytes()[:24]

    assert head[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", head[16:24]) == (1280, 640)
    assert png.stat().st_size <= 1_000_000


def test_the_header_is_an_animation_of_the_same_size_and_small():
    gif = IMAGES / "social-preview.gif"
    head = gif.read_bytes()[:10]

    assert head[:6] == b"GIF89a"
    assert struct.unpack("<HH", head[6:10]) == (1280, 640)
    assert gif.stat().st_size <= 2_000_000


def test_the_readme_opens_on_the_animation_and_names_no_image_that_is_not_there():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    first = readme.splitlines()[:FIRST_SCREEN]

    assert first[0] == '<div align="center">'
    assert first[2].startswith('<img src="docs/images/social-preview.gif" width="100%" alt="')
    for target in re.findall(r'(?:src|srcset)="([^"]+)"|!\[[^\]]*\]\(([^)\s]+)\)', readme):
        path = target[0] or target[1]
        assert path.startswith("https://") or (REPO / path).is_file(), path


def test_the_mark_is_two_chevrons_one_above_the_other():
    """The owner's pick, 2026-12-11: a guard's stripes, and the two v's of the name. It is
    one colour and two strokes, so it holds at 16 pixels."""
    compose = _load("compose")
    svg = compose.logo_svg()

    assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96"')
    assert re.findall(r'<path d="([^"]+)"', svg) == ["M15 18 L48 50 L81 18",
                                                    "M15 47 L48 79 L81 47"]
    assert svg.count('stroke-linecap="round"') == svg.count('stroke-linejoin="round"') == 1
    assert 'role="img" aria-label="valvur"' in svg


def test_the_committed_mark_is_the_one_the_header_is_composed_with():
    compose = _load("compose")
    committed = (IMAGES / "logo.svg").read_text(encoding="utf-8")

    assert committed == compose.logo_svg()
    assert json.loads((IMAGES / "media.json").read_text(encoding="utf-8"))["mark"] == \
        hashlib.sha256(committed.encode()).hexdigest()

