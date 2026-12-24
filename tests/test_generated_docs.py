"""R24.2: the docs' facts are generated, not compared (D55a).

A fact the code holds, such as a tool's fields, a path in the Scan Container or a
setting's variable, is written into the docs by `scripts/generate_docs.py`, between
`<!-- generated: <name> -->` and `<!-- /generated -->`. One test regenerates every
block and names the one that differs, in place of a test per fact that compared the
code with the prose around it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _generator():
    spec = importlib.util.spec_from_file_location("generate_docs",
                                                  REPO / "scripts" / "generate_docs.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_docs"] = module
    spec.loader.exec_module(module)
    return module


def test_every_generated_block_is_what_the_code_says():
    stale = _generator().stale()
    assert not stale, (
        "generated blocks differ from the code: "
        + ", ".join(f"{name} in {path}" for path, name in stale)
        + "; run `uv run python scripts/generate_docs.py`")


def test_a_stale_block_is_named_and_rewritten(tmp_path):
    generate = _generator()
    doc = tmp_path / "doc.md"
    doc.write_text("before\n<!-- generated: demo -->\nold\n<!-- /generated -->\nafter\n")
    blocks = {"demo": lambda: "new\n"}

    assert generate.stale([doc], blocks) == [(doc, "demo")]
    generate.write([doc], blocks)
    assert doc.read_text() == ("before\n<!-- generated: demo -->\n\nnew\n\n"
                               "<!-- /generated -->\nafter\n")
    assert generate.stale([doc], blocks) == []


def test_every_block_is_used_and_every_marker_names_a_block():
    generate = _generator()
    used = {name for path in generate.FILES for name in generate.names(path.read_text())}
    assert used == set(generate.BLOCKS), (
        f"unused: {sorted(set(generate.BLOCKS) - used)}; "
        f"unknown: {sorted(used - set(generate.BLOCKS))}")


# ------------------------------------------ the settings' tables (04, Requirement 1.4)


def _rows(document: str, block: str) -> list[list[str]]:
    """The rows of the table a generated block holds, each as its cells."""
    text = (REPO / "docs" / document).read_text(encoding="utf-8")
    [body] = [m["body"] for m in _generator().BLOCK.finditer(text) if m["name"] == block]
    lines = [line for line in body.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]]


def test_the_cli_guide_lists_all_sixteen_settings():
    from valvur import settings

    rows = _rows("CLI.md", "settings-all")

    assert [cells[0] for cells in rows] == [f"`{row.key}`" for row in settings.SETTINGS]
    assert len(rows) == 16
    for cells, row in zip(rows, settings.SETTINGS, strict=True):
        assert cells[1] == f"`{row.variable}`" + (", retired to the file" if row.retired else "")
        assert cells[2] == (f"`{row.default}`" if row.default is not None else row.default_note)
        assert cells[3] == row.meaning


def test_the_air_gapped_table_names_what_it_named_with_its_own_text():
    from valvur import settings

    rows = _rows("AIR-GAPPED.md", "settings")
    meaning = {row.key: row.meaning for row in settings.SETTINGS}

    # The same 11 as 1.7.0's guide, in its order, each with its variable as it wrote it.
    assert [(cells[0], cells[1]) for cells in rows] == [
        ("`db_repository`", "`VALVUR_DB_REPOSITORY`"),
        ("`db_insecure`", "`VALVUR_DB_INSECURE=1`"),
        ("`index_repository`", "`VALVUR_INDEX_REPOSITORY`"),
        ("`index_insecure`", "`VALVUR_INDEX_INSECURE=1`"),
        ("`name_index_url`", "`VALVUR_NAME_INDEX_URL`"),
        ("`kev_url`", "`VALVUR_KEV_URL`"),
        ("`epss_url`", "`VALVUR_EPSS_URL`"),
        ("`osv_url`", "`VALVUR_OSV_URL`"),
        ("`image`", "`VALVUR_IMAGE`"),
        ("`fetch`", "`VALVUR_FETCH`"),
        ("`container_network`", "`VALVUR_CONTAINER_NETWORK`, retired to the file"),
    ]
    # The table's one line comes first in each row, and the guide's own text follows it.
    for cells in rows:
        assert cells[2].startswith(meaning[cells[0].strip("`")]), cells[0]
    kept = " ".join(cells[2] for cells in rows)
    for words in ("server gave HTTP response to HTTPS client", "the only source tried",
                  "`malicious` tag", "the shim's own switch, not Trivy's", "`malicious/`",
                  "`ghcr.io/maverickhq/valvur-index:latest`",
                  "keeps the snapshot shipped in the image", "findings rank without EPSS",
                  "The shim fetches them itself", "mirror of `ghcr.io/maverickhq/valvur`",
                  "ADR-0025", "`--network=none`", "says so once"):
        assert words in kept, words


def test_the_cli_guide_counts_the_commands_once_from_the_table():
    """04, Requirement 3.4. `docs/CLI.md` said nine commands in its generated list and
    eight in a sentence written by hand further down, which had missed `check`."""
    import argparse
    import re

    from valvur import cli

    generate = _generator()
    # What `--help` lists: every printed name but the old ones and the client's own.
    assert cli.LISTED == tuple(
        name for module in cli.MODULES for name in module.NAMES
        if name not in getattr(module, "UNLISTED", ()))
    assert set(cli.COMMANDS) - set(cli.LISTED) == {"explain", "cache", "mcp"}
    [sub] = [a for a in cli.build_parser()._actions
             if isinstance(a, argparse._SubParsersAction)]
    assert sub.metavar == "{" + ",".join(cli.LISTED) + "}"

    text = (REPO / "docs" / "CLI.md").read_text(encoding="utf-8")
    counts = [word.lower() for word in re.findall(r"(\w+)\s+commands\b", text)
              if word.lower() in generate.NUMBERS or word.isdigit()]
    assert counts == [generate.NUMBERS[len(cli.LISTED)]]
    assert generate.cli_commands().startswith(
        f"{generate.NUMBERS[len(cli.LISTED)].capitalize()} commands in all: `scan`")
