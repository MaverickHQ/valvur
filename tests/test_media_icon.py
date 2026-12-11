"""R53.10: the icon, the mark on the house's ground, and the listings that show it.

A directory shows a project as a small square, and some crop it to a circle; the mark
alone, light green on nothing, is lost on a white page. `scripts/media/compose.py`
writes `docs/images/icon.png`: the mark on the header's ground, in a square. The Claude
Code plugin carries a copy (its manifest's `icon` is a path inside the plugin), and the
MCP Registry's entry names the file by its address in the repository. The Actions
Marketplace takes no image, only one of its own icons and a colour; that is in
`MaverickHQ/valvur-action`'s `action.yml`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ICON = REPO / "docs" / "images" / "icon.png"
PLUGIN = REPO / "plugins" / "valvur"
ADDRESS = "https://raw.githubusercontent.com/MaverickHQ/valvur/main/docs/images/icon.png"


def _compose():
    spec = importlib.util.spec_from_file_location(
        "media_compose", REPO / "scripts" / "media" / "compose.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules[spec.name] = module  # type: ignore[union-attr]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def test_the_icon_s_mark_is_centred_and_keeps_inside_a_circle_s_crop():
    """Every stroke's end, its round cap included, is inside the circle the square
    holds, with a tenth of the side to spare; and the mark sits on the square's centre."""
    compose = _compose()
    side = 512

    chevrons, half = compose.placed(side)

    points = [point for chevron in chevrons for point in chevron]
    assert len(chevrons) == 2 and len(points) == 6
    assert max(math.hypot(x - side / 2, y - side / 2) for x, y in points) + half \
        <= side / 2 - side / 10
    xs, ys = [x for x, _ in points], [y for _, y in points]
    assert (min(xs) + max(xs)) / 2 == side / 2
    assert (min(ys) + max(ys)) / 2 == side / 2
    assert max(xs) - min(xs) >= side / 3, "a mark too small to read at 16 pixels"


def test_the_committed_icon_is_a_square_png_the_manifest_names():
    """Composed with Pillow on a Mac and committed, as the header is: the manifest
    holds its SHA-256, so an icon replaced by hand is one the manifest does not name."""
    data = ICON.read_bytes()

    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", data[16:24]) == (512, 512)
    assert len(data) <= 100_000
    assert json.loads((ICON.parent / "media.json").read_text(encoding="utf-8"))["icon"] == \
        hashlib.sha256(data).hexdigest()


def test_the_plugin_carries_the_icon_its_manifest_names():
    """Anthropic's directory reads `icon` from `plugin.json` as a path inside the plugin
    (the plugins reference, read 2026-12-11), so the plugin holds its own copy, the
    committed icon byte for byte. `claude plugin validate --strict` in `test_plugin.py`
    holds the field's name where the CLI is installed."""
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text())

    assert manifest["icon"] == "./icon.png"
    assert (PLUGIN / "icon.png").read_bytes() == ICON.read_bytes()


def test_the_registry_s_entry_names_the_icon_at_its_address_in_the_repository():
    """The MCP Registry's entry takes `icons`, each an HTTPS address of at most 255
    characters (its schema of 2025-12-11); a client must show a PNG and need not show an
    SVG, and GitHub serves a raw SVG as plain text, which a browser will not draw. So
    one icon, the PNG, where the default branch serves it: a release publishes the entry
    after `main` holds the file."""
    entry = json.loads((REPO / "docs" / "mcp-registry" / "server.json").read_text())

    assert entry["icons"] == [{"src": ADDRESS, "mimeType": "image/png", "sizes": ["512x512"]}]
    assert len(ADDRESS) <= 255
    assert ICON == REPO / ADDRESS.split("/valvur/main/", 1)[1]


def test_the_listing_guide_says_how_each_directory_takes_the_mark():
    listing = (REPO / "docs" / "LISTING.md").read_text(encoding="utf-8")
    section = listing.split("\n## The mark, on each listing\n", 1)[1].split("\n## ", 1)[0]

    for said in ("`plugins/valvur/icon.png`", "`docs/mcp-registry/server.json`",
                 "`chevrons-down`", "no field for one"):
        assert said in section, said
