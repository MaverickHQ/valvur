"""`valvur update`: the image, the database, the KEV copy and the index, as the MCP
tool runs them (`updating.run`); or, with `--prune` or `--clear`, tidy the cache."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import _shared

NAMES = ("update",)


def register(subparsers) -> None:
    update_cmd = subparsers.add_parser(
        "update",
        help="Pull the image if it is not local, and fetch the vulnerability database "
        "and the package-name index into the local cache",
    )
    update_cmd.add_argument(
        "path", nargs="?", default=None,
        help="Also fetch OSV's databases for the lockfiles in this project, when absent "
        "or stale, so a scan with no network has them (a pipeline step's first half).",
    )
    update_cmd.add_argument(
        "--if-stale",
        action="store_true",
        help="Refresh only what a scan would refresh now: the database, the index, "
        "the malicious list, KEV or EPSS, each when absent or past its age. Cheap "
        "enough to put in a pre-commit hook, a cron entry or CI — the freshness "
        "check needs no network at all.",
    )
    update_cmd.add_argument(
        "--prune", action="store_true",
        help="Fetch nothing; remove the published image's local tags that are not this "
        "shim's version, and index files the metadata no longer names, each listed "
        "first. Never the database, never this shim's image. `valvur doctor` shows "
        "what is cached.",
    )
    update_cmd.add_argument(
        "--clear", action="store_true",
        help="Fetch nothing; remove the vulnerability database, the package-name index "
        "and the KEV copy. Waits for a running scan. The next scan fetches them again.",
    )
    update_cmd.add_argument(
        "--build-index",
        action="store_true",
        help="Build the package-name index from the registries themselves instead of "
        "pulling the published one. Minutes rather than seconds; what the daily "
        "workflow that publishes the index runs, and the fallback when it is "
        "unreachable.",
    )


def run(args: argparse.Namespace, runner=None) -> int:
    """Fetch, or tidy; 0 when every fetch that was due succeeded."""
    # deferred: startup; each command loads only what it runs.
    from .. import engine_host, updating

    if getattr(args, "prune", False) or getattr(args, "clear", False):
        # What `cache` did (D12): tidy the host cache, and fetch nothing.
        return _shared.print_cache(clear=args.clear, prune=args.prune)
    path = getattr(args, "path", None)
    updated = updating.run(print, runner or engine_host.for_scan(),
                           build_index=args.build_index,
                           if_stale=getattr(args, "if_stale", False),
                           workspace=Path(path).resolve() if path else None)
    return 0 if updated.ok else 1
