"""`valvur gate`: exit 1 if the last scan's results should not ship. For CI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .. import gate as _gate
from .. import locking as _locking
from .. import reftree as _reftree
from .. import service
from . import _shared

NAMES = ("gate",)


def register(subparsers) -> None:
    gate_cmd = subparsers.add_parser(
        "gate",
        help="Exit 1 if the last scan's results should not ship: an incomplete run, a "
        "lapsed suppression, or an active finding at or above --fail-on. For CI.",
    )
    gate_cmd.add_argument("path", nargs="?", default=".", type=_shared.workspace,
                          help="Workspace that was scanned")
    gate_cmd.add_argument(
        "--fail-on", default=_gate.DEFAULT_THRESHOLD, choices=_gate.THRESHOLDS,
        help="Lowest severity of an active finding that fails the gate (default: high). "
        "`any` is every active finding — what valvur's own release gate uses.",
    )
    gate_cmd.add_argument(
        "--new-since", default=None, metavar="REF",
        help="Fail only on findings that REF does not already have: a branch, a tag or "
        "a commit. valvur scans REF's tree itself, into its cache, and compares by "
        "fingerprint. An incomplete run and a lapsed suppression still fail. In CI the "
        "checkout needs REF's commit: `fetch-depth: 0`.",
    )
    gate_cmd.add_argument(
        "--no-inconclusive", action="store_true",
        help="Also fail an `inconclusive` scan: one whose data was too old to be "
        "evidence, or that never inspected part of the tree.",
    )


def run(args: argparse.Namespace, runner=None) -> int:
    """Print the verdict, and exit with it."""
    import os

    workspace = Path(args.path).resolve()
    base = None
    if getattr(args, "new_since", None):
        try:
            base = service.base_scan(workspace, args.new_since, runner=runner)
        except _reftree.NotResolved as unresolved:
            # Nothing was compared, so nothing passed. A pull request's job checks out
            # one commit by default (R50.1), which is the usual reason.
            why = "" if isinstance(unresolved, _reftree.NoGit) else (
                ". In CI the usual cause is a shallow checkout: give actions/checkout "
                "`fetch-depth: 0`, or fetch the base branch first")
            verdict = _gate.Verdict([f"{unresolved}, so nothing was compared{why}"],
                                    "gate: the base could not be read", 1)
            print(_gate.render(verdict,
                               annotations=os.environ.get("GITHUB_ACTIONS") == "true"))
            return verdict.exit_code
        except _locking.Busy as busy:
            print(f"  ! {busy}", file=sys.stderr)
            return 1
    verdict = _gate.evaluate(workspace, fail_on=args.fail_on,
                             no_inconclusive=args.no_inconclusive, base=base)
    print(_gate.render(verdict, annotations=os.environ.get("GITHUB_ACTIONS") == "true"))
    return verdict.exit_code
