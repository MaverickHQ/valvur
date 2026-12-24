"""`valvur init` (D10): prints each MCP client's block and a starter
`.security-scan.toml`; with `--write`, writes what it prints, never over what is
there (the owner's decision, 2026-09-28)."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import _shared

NAMES = ("init",)


def register(subparsers) -> None:
    init_cmd = subparsers.add_parser(
        "init",
        help="Print each MCP client's block and a starter .security-scan.toml; --write "
        "writes them, never over what is there",
    )
    init_cmd.add_argument("path", nargs="?", default=".", type=_shared.workspace,
                          help="The project")
    init_cmd.add_argument(
        "--write", action="store_true",
        help="Write what init prints: the starter .security-scan.toml when there is none, "
        "valvur into each client's file in the project, beside what is there, and the "
        "skill for Claude Code and Kiro. Never overwrites.",
    )
    # deferred: startup; each command loads only what it runs.
    from ..mcp.clients import CLIENTS as _CLIENTS

    init_cmd.add_argument(
        "--client", action="append", metavar="CLIENT", choices=[c.key for c in _CLIENTS],
        help="With --write, the client whose file to write (repeatable); by default, each "
        "found here, or Claude Code.",
    )


def run(args: argparse.Namespace, runner=None) -> int:
    """Print, or write; 1 when something that should have been written was not."""
    # deferred: startup; each command loads only what it runs.
    from .. import initialize

    workspace = Path(args.path).resolve()
    if not getattr(args, "write", False):
        print(initialize.render(workspace), end="")
        return 0
    lines, ok = initialize.write(workspace, getattr(args, "client", None))
    print("valvur init --write, in " + str(workspace) + ":")
    for line in lines:
        print(f"  {line}")
    return 0 if ok else 1
