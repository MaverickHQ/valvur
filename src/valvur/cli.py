"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from typing import Any

from .commands import _shared, check, doctor, gate, init, read, scan, suppress, update
from .version import __version__


def _database_needs_refresh() -> bool:
    # deferred: startup; each command loads only what it runs.
    from . import updating

    return updating.database_due()


def _name_index_needs_refresh() -> bool:
    # deferred: startup; each command loads only what it runs.
    from . import updating

    return updating.index_due()


def _refresh_name_index(*, build: bool = False) -> bool:
    # deferred: startup; each command loads only what it runs.
    from . import updating

    return updating.refresh_index(print, build=build)


def _ensure_image_for_update(runner) -> bool:
    # deferred: startup; each command loads only what it runs.
    from . import updating

    return updating.ensure_image(runner, print)


def _refresh_kev() -> None:
    # deferred: startup; each command loads only what it runs.
    from . import updating

    updating.refresh_kev(print)


def build_parser() -> argparse.ArgumentParser:
    """The nine commands and their arguments — what `valvur --help` prints, held
    byte for byte by `tests/test_cli_help_golden.py` across the move that made
    `main` a table (28.4.2)."""
    parser = argparse.ArgumentParser(prog="valvur", description=__doc__)
    # One issue template asks people to run this and it did not exist (task 16.4) —
    # the same class as the verification command found in 11.0, and found the same
    # way, by running what the documentation says. Reports the shim's version; the
    # image's is checked against it at scan time (F1.9).
    parser.add_argument(
        "--version", action="version", version=f"valvur {__version__}"
    )
    # Seven commands (D12, R6.5), `init` the eighth and `check` the ninth (D28);
    # `explain` and `cache` still parse, for one release, and say what replaced them.
    # `mcp` is for an MCP client, not a person, so the usage line keeps the nine.
    sub = parser.add_subparsers(
        dest="command", required=True,
        metavar="{scan,update,findings,status,doctor,gate,suppress,init,check}")
    scan.register(sub)

    update.register(sub)

    read.register(sub)

    doctor.register(sub)

    gate.register(sub)

    cache_cmd = sub.add_parser(
        "cache", help="Now `doctor`, `update --prune` and `update --clear`",
    )
    cache_cmd.add_argument(
        "--clear", action="store_true",
        help="Remove the vulnerability database, the package-name index and the KEV copy. "
        "Waits for a running scan. The next scan fetches them again.",
    )
    cache_cmd.add_argument(
        "--prune", action="store_true",
        help="Remove the published image's local tags that are not this shim's version, "
        "and index files the metadata no longer names — each listed first. Never the "
        "database, never this shim's image. Waits for a running scan.",
    )

    suppress.register(sub)

    init.register(sub)

    check.register(sub)

    sub.add_parser(
        "mcp",
        help="The MCP server over stdio, as `valvur-mcp`: what an MCP client starts, "
        "not run by hand",
        description="The MCP server over stdio, the one `valvur-mcp` starts. The official "
        "MCP Registry runs a package's CLI, `uvx valvur==<version> mcp`; the configuration "
        "`valvur init` writes names `valvur-mcp`. It takes no arguments: profiles and "
        "workspaces are the tools' arguments.",
    )

    return parser


def _cmd_mcp(args: argparse.Namespace, runner=None) -> int:
    """`mcp`: the server `valvur-mcp` runs, under the name the MCP Registry can start."""
    # deferred: startup; each command loads only what it runs.
    from .mcp import server

    return server.main([])


def _cmd_cache(args: argparse.Namespace, runner=None) -> int:
    """`cache`, kept through 1.x (D12): `doctor` shows the inventory, and `update
    --prune` and `update --clear` tidy it."""
    print("`valvur cache` is now `valvur doctor` for what is cached, and "
          "`valvur update --prune` or `valvur update --clear` to reclaim it.",
          file=sys.stderr)
    return _shared.print_cache(clear=args.clear, prune=args.prune)


#: One command, one function (28.4.2): `main` was 292 lines of parsers and an
#: `if args.command ==` chain, and the only way to find `doctor`'s behaviour was
#: to read past `update`'s. A test holds this table to the parser's subcommands.
COMMANDS: dict[str, Any] = {
    "findings": read,
    "explain": read,
    "status": read,
    "suppress": suppress,
    "gate": gate,
    "cache": _cmd_cache,
    "doctor": doctor,
    "update": update,
    "scan": scan,
    "init": init,
    "check": check,
    "mcp": _cmd_mcp,
}


def main(argv: list[str] | None = None, *, runner=None) -> int:
    args = build_parser().parse_args(argv)
    return getattr(COMMANDS[args.command], "run", COMMANDS[args.command])(args, runner)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
