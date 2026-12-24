"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from types import ModuleType

from .commands import cache, check, doctor, gate, init, mcp, read, scan, suppress, update
from .version import __version__

#: The commands, one module each, in the order `--help` prints them (04, D83g). A
#: module adds its own parser or parsers, and is in this table once.
MODULES: tuple[ModuleType, ...] = (scan, update, read, doctor, gate, cache, suppress, init,
                                   check, mcp)

#: Each printed name, and the module that serves it: `read` serves three. A test holds
#: this table to the parser's subcommands.
COMMANDS: dict[str, ModuleType] = {name: module for module in MODULES
                                   for name in module.NAMES}

#: What the usage line and the guide list (04, Requirement 3.4): every printed name
#: but the ones a module marks `UNLISTED`, which still parse. `explain` and `cache`
#: are old names kept through 1.x (D12); `mcp` is for an MCP client, not a person.
LISTED: tuple[str, ...] = tuple(name for module in MODULES for name in module.NAMES
                                if name not in getattr(module, "UNLISTED", ()))


def build_parser() -> argparse.ArgumentParser:
    """The commands and their arguments: what `valvur --help` prints, held byte for
    byte by `tests/test_cli_help_golden.py` across the move that made `main` a table
    (28.4.2) and the one that made each command a module (04)."""
    parser = argparse.ArgumentParser(prog="valvur", description=__doc__)
    # One issue template asks people to run this and it did not exist (task 16.4) —
    # the same class as the verification command found in 11.0, and found the same
    # way, by running what the documentation says. Reports the shim's version; the
    # image's is checked against it at scan time (F1.9).
    parser.add_argument(
        "--version", action="version", version=f"valvur {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True,
                                metavar="{" + ",".join(LISTED) + "}")
    for module in MODULES:
        module.register(sub)
    return parser


def main(argv: list[str] | None = None, *, runner=None) -> int:
    args = build_parser().parse_args(argv)
    return COMMANDS[args.command].run(args, runner)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
