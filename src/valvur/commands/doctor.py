"""`valvur doctor`: every precondition a scan needs, what the cache holds, the
snippet for one MCP client, and `--bundle` for an issue."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import _shared

NAMES = ("doctor",)


def register(subparsers) -> None:
    doctor_cmd = subparsers.add_parser(
        "doctor",
        help="Check that this machine can scan — runtime, image, database, index, "
        "SELinux, TLS trust, MCP client configuration — and say what to fix",
    )
    doctor_cmd.add_argument("path", nargs="?", default=".", type=_shared.workspace,
                            help="Workspace to check")
    doctor_cmd.add_argument(
        "--network", action="store_true",
        help="Also probe whether the registries a first run and the full profile need "
        "are reachable (one bounded TCP connect per host). Off by default: without it "
        "doctor opens no socket.",
    )
    # deferred: startup; each command loads only what it runs.
    from ..mcp.clients import CLIENTS as _CLIENTS

    doctor_cmd.add_argument(
        "--client", choices=[c.key for c in _CLIENTS], metavar="CLIENT",
        help="Print the file and the snippet for one MCP client, and nothing else: "
        + ", ".join(c.key for c in _CLIENTS),
    )
    doctor_cmd.add_argument(
        "--bundle", nargs="?", const=".", default=None, metavar="DIR",
        help="Also write a tarball for an issue into DIR (default: here): this report, "
        "the versions of everything involved, and the last scan's run.json. Never "
        "source, never raw output, never findings.",
    )
    doctor_cmd.add_argument(
        "--settings", action="store_true",
        help="Also list every machine setting with the value in use and where it came "
        "from: a variable, the settings file, or the default.",
    )


def run(args: argparse.Namespace, runner=None) -> int:
    """Print the report; 1 when a check failed."""
    # deferred: startup; each command loads only what it runs.
    from .. import doctor as _doctor

    if getattr(args, "client", None):
        # The snippet a person pastes (29.2.2), from the one table the README
        # renders from, so the two cannot disagree.
        # deferred: startup; each command loads only what it runs.
        from ..mcp import clients as _clients

        entry = _clients.client(args.client)
        print(f"{entry.name} reads {' or '.join(entry.files)}:\n")
        print(_clients.snippet(entry))
        print(f"Then: {entry.after}. ({entry.verified}.)")
        return 0
    workspace = Path(args.path).resolve()
    checks = _doctor.run(workspace, network=args.network)
    print(_doctor.render(checks, workspace))
    if getattr(args, "settings", False):
        print("\n" + _doctor.settings_report())
    if args.bundle is not None:
        archive = _doctor.bundle(workspace, checks, Path(args.bundle))
        print(f"bundle: {archive} — the report above, the versions, the last "
              "run.json; never source, never raw output. Attach it to an issue.")
    return 1 if _doctor.failed(checks) else 0
