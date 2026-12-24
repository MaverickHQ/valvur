"""`valvur check` (D28): before installing, is each package real, near a popular
one, or published as malicious? The `check_package` tool's answer, one computation
for both (F9.3)."""

from __future__ import annotations

import argparse
import sys

from . import _shared

NAMES = ("check",)


def register(subparsers) -> None:
    check_cmd = subparsers.add_parser(
        "check",
        help="Before installing: does each package exist, is it one edit from a popular "
        "one, was it published as malicious? Offline; never asks a registry",
        epilog="Exit status: 0 when no package is flagged, 1 when any is (nonexistent, "
        "near-miss, malicious or a confusion exposure), 2 on an error.",
    )
    check_cmd.add_argument("ecosystem",
                           help="npm, pip (or pypi), cargo, gem, composer; go and maven "
                           "answer unknown")
    check_cmd.add_argument("packages", nargs="+", metavar="NAME[@VERSION]",
                           help="Up to 50; `@scope/name@1.2.3` for npm, `name==1.2.3` "
                           "works too")
    check_cmd.add_argument("--project", default=".", type=_shared.workspace,
                           help="The project whose registry configuration applies "
                           "(default: here)")
    check_cmd.add_argument("--json", action="store_true",
                           help="The answers as JSON, as the check_package tool gives them")


def run(args: argparse.Namespace, runner=None) -> int:
    """The answer, and whether any package should stop an install."""
    import json

    # deferred: startup; each command loads only what it runs.
    from .. import operations, packages

    # deferred: startup; each command loads only what it runs.
    from ..refusal import Refusal

    asked = [dict(zip(("ecosystem", "name", "version"),
                      packages.parse(args.ecosystem, spec), strict=True))
             for spec in args.packages]
    try:
        text, answer = operations.check_package_reply(
            {"packages": asked, "workspace": args.project})
    except Refusal as refused:
        print(f"valvur check: {refused}", file=sys.stderr)
        return 2
    print(json.dumps(answer, indent=2) if args.json else text)
    return 1 if answer["flagged"] else 0
