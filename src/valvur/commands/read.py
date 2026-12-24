"""`valvur findings`, `status` and the old name `explain`: the same operations the
MCP tools call, so the two surfaces cannot drift (F9.3). Both call
`valvur.operations`; there is no second implementation."""

from __future__ import annotations

import argparse
import sys

from . import _shared

NAMES = ("findings", "explain", "status")
#: The old name of `findings --fingerprint`: it parses through 1.x, and is not listed.
UNLISTED = ("explain",)


def register(subparsers) -> None:
    findings_cmd = subparsers.add_parser(
        "findings", help="The last scan's findings, filtered; one in full by --fingerprint")
    findings_cmd.add_argument("path", nargs="?", default=".", type=_shared.workspace)
    findings_cmd.add_argument("--fingerprint", help="One finding, in full")
    findings_cmd.add_argument("--group", help="A group's id, from findings.json")
    findings_cmd.add_argument("--rule")
    findings_cmd.add_argument("--path", dest="finding_path", metavar="PREFIX",
                              help="Findings under this path, on whole segments")
    findings_cmd.add_argument("--status", choices=["new", "persisting", "regressed"])
    findings_cmd.add_argument(
        "--owasp", metavar="CATEGORY",
        help="An OWASP category the findings' rules are mapped to, such as A05:2025")
    findings_cmd.add_argument("--limit", type=int)
    findings_cmd.add_argument("--include-suppressed", action="store_true")
    findings_cmd.add_argument(
        "--inventory", action="store_true",
        help="Also list the sinks named for review, which are not findings by themselves")

    explain_cmd = subparsers.add_parser("explain", help="Now `findings --fingerprint`")
    explain_cmd.add_argument("fingerprint")
    explain_cmd.add_argument("path", nargs="?", default=".", type=_shared.workspace)

    status_cmd = subparsers.add_parser("status", help="What the last scan actually did")
    status_cmd.add_argument("path", nargs="?", default=".", type=_shared.workspace)


def run(args: argparse.Namespace, runner=None) -> int:
    """Print the operation's reply; 1 when there is no scan to read, or no such finding."""
    # deferred: startup; each command loads only what it runs.
    from .. import operations

    if args.command == "explain":
        # One release, then gone (D12): the old name says what replaced it, on
        # stderr, so a script reading stdout still reads the finding.
        print(f"`valvur explain` is now `valvur findings --fingerprint {args.fingerprint}`.",
              file=sys.stderr)
    handler = {
        "findings": operations.findings,
        "explain": operations.findings,
        "status": operations.scan_status,
    }[args.command]
    payload = {"workspace": args.path}
    for field, key in (("status", "status"), ("limit", "limit"),
                       ("fingerprint", "fingerprint"), ("group", "group"),
                       ("rule", "rule"), ("finding_path", "path"), ("owasp", "owasp")):
        if getattr(args, field, None) is not None:
            payload[key] = getattr(args, field)
    if getattr(args, "include_suppressed", False):
        payload["include_suppressed"] = True
    if getattr(args, "inventory", False):
        payload["inventory"] = True
    try:
        print(handler(payload))
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc))
        return 1
    return 0
