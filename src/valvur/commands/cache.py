"""`valvur cache`, kept through 1.x (D12): `doctor` shows what is cached, and
`update --prune` and `update --clear` tidy it. The old name says so, then does it."""

from __future__ import annotations

import argparse
import sys

from . import _shared

NAMES = ("cache",)
#: An old name: it parses through 1.x, and is not listed.
UNLISTED = ("cache",)


def register(subparsers) -> None:
    cache_cmd = subparsers.add_parser(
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


def run(args: argparse.Namespace, runner=None) -> int:
    """Say what replaced the name, on stderr, then list, prune or clear."""
    print("`valvur cache` is now `valvur doctor` for what is cached, and "
          "`valvur update --prune` or `valvur update --clear` to reclaim it.",
          file=sys.stderr)
    return _shared.print_cache(clear=args.clear, prune=args.prune)
