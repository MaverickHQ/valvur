"""`valvur scan`: the Scan Run, from the terminal, through the one scan service
(D51)."""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from .. import coverage as _coverage
from .. import gate as _gate
from .. import locking as _locking
from .. import profiles as _profiles
from .. import reftree as _reftree
from .. import service
from ..events import Event, Kind
from . import _shared

NAMES = ("scan",)


def _positive(raw: str) -> int:
    value = int(raw)
    if value < 1:
        raise argparse.ArgumentTypeError("--jobs must be at least 1")
    return value


def _positive_seconds(raw: str) -> float:
    value = float(raw)
    if not value > 0:
        raise argparse.ArgumentTypeError("--budget must be a positive number of seconds")
    return value


def stop_on_interrupt(cancellation: service.Cancellation) -> None:
    """Make Ctrl-C mean stop (F1.11, task 16.2).

    Without this the shim exits and the Scanner containers run to completion, because
    the daemon owns their lifecycle — measured, `docker run` forwards nothing useful.
    The developer cancels and the machine keeps working, with the scratch mount
    holding raw output and live credentials (F5.7) alive for the duration.

    Interruption is its OWN outcome. "A Scanner produced no report" is already a
    failure path (Phase 3), so an interrupted scan must not be reportable as a failed
    one — and no Results Folder is written at all, because exiting here happens long
    before results.write().
    """
    import signal

    # deferred: startup; each command loads only what it runs.
    from .. import owner

    def handle(_signum, _frame):
        runtime = None
        with contextlib.suppress(Exception):
            runtime = cancellation.runner.runtime
        # By label, synchronously (R3.6): this handler runs on the thread that
        # reads the engine, so nothing may wait on that thread here.
        stopped = owner.kill_mine(runtime) if isinstance(runtime, str) else 0
        print(
            f"\n  ! interrupted — stopped {stopped} scanner(s)"
            if stopped
            else "\n  ! interrupted",
            file=sys.stderr,
        )
        print("  ! no results written", file=sys.stderr)
        # 130 is the shell convention for "terminated by SIGINT".
        raise SystemExit(130)

    with contextlib.suppress(ValueError):   # not the main thread; nothing to install
        signal.signal(signal.SIGINT, handle)
        # A cancelled CI job sends SIGTERM (29.0.2); until then only Ctrl-C stopped
        # the fleet and a cancelled job left its containers to the daemon.
        signal.signal(signal.SIGTERM, handle)


def register(subparsers) -> None:
    scan_cmd = subparsers.add_parser("scan", help="Scan a workspace")
    scan_cmd.add_argument("path", nargs="?", default=".", type=_shared.workspace,
                          help="Workspace to scan")
    scan_cmd.add_argument(
        "--profile", default=_profiles.DEFAULT,
        # The retired 0.1.0rc1 names still resolve, so a script or agent config
        # written against the rc keeps working; they are not advertised.
        choices=[*_profiles.SCANNERS, *_profiles.ALIASES],
        metavar="{offline,full}",
        help="offline (default) runs every Scanner with --network=none. "
        + _profiles.FULL_ADDS,
    )
    scan_cmd.add_argument(
        "--offline",
        action="store_true",
        help="Force the offline Profile regardless of --profile. Checks needing a "
        "registry report as unverified rather than clean.",
    )
    scan_cmd.add_argument(
        "--sbom", action="store_true",
        help="Also write the SBOM (sbom.cdx.json) and check dependency licences from it; "
        "`sbom = true` under [scan] in .security-scan.toml asks for it every time.",
    )
    scan_cmd.add_argument(
        "--out", default=None, metavar="DIR",
        help="Write .security-scan/ under DIR instead of the workspace, for a checkout "
        "mounted read-only; `gate`, `findings` and `status` then read DIR.",
    )
    scan_cmd.add_argument(
        "--ref", default=None, metavar="REF",
        help="Scan this commit's tree instead of the working tree: a branch, a tag or a "
        "commit. Read with git's plumbing, so nothing is checked out and the repository "
        "is not changed. Needs --out, since the workspace's own result is of the "
        "working tree.",
    )
    scan_cmd.add_argument(
        "--budget", type=_positive_seconds, default=None, metavar="SECONDS",
        help="Stop the Scanners past this many seconds: nothing new starts, what is "
        "running is stopped, and the result is reported incomplete with the cut "
        "Scanners named. Default: none here (Ctrl-C is yours); 300 over MCP.",
    )
    scan_cmd.add_argument(
        "--fresh", action="store_true",
        help="Run every Scanner. By default Trivy's and OSV-Scanner's last result is "
        "reused when no dependency file and none of their data has changed since; a "
        "fresh result replaces it.",
    )
    scan_cmd.add_argument(
        "--jobs", type=_positive, default=None, metavar="N",
        help="How many Scanners run at once (default: all of them). Docker Desktop's "
        "default memory cannot always start eight containers together; two or "
        "three at a time trades speed for not being killed. `jobs` in "
        "~/.config/valvur/config.toml sets the same default for the MCP server.",
    )


def warn_if_name_index_stale(run) -> None:
    """The index's counterpart to the warning above (ADR-0018). Its failure
    direction is the opposite — an old index overstates rather than misses — so it
    gets its own sentence rather than a copy of the database's."""
    # deferred: startup; each command loads only what it runs.
    from .. import datasets

    age = run.name_index_age_days
    if not datasets.NAME_INDEX.stale(age):
        return
    print(f"  ! the package-name index is {age:.0f} days old. Run `valvur update`.",
          file=sys.stderr)
    print("  ! dependency existence was checked against a list that predates anything "
          "registered since.", file=sys.stderr)


def warn_if_database_stale(run) -> None:
    """Tell them in the terminal, not only in a file they may never open.

    Until 2026-09-05 the age of the database that decides whether findings exist was
    computed and reported nowhere at all.
    """
    # deferred: startup; each command loads only what it runs.
    from .. import datasets

    age = run.db_age_days
    if not datasets.DATABASE.stale(age):
        return

    unsuppressed = [f for f in run.findings if not f.suppressed]
    print(f"  ! the vulnerability database is {age:.0f} days old", file=sys.stderr)
    if not unsuppressed:
        print(
            "  ! THIS SCAN FOUND NOTHING, AND THAT IS NOT EVIDENCE THERE IS NOTHING.",
            file=sys.stderr,
        )
        print(
            f"  ! roughly {age:.0f} days of advisories are missing. "
            "Run `valvur update` and rescan.",
            file=sys.stderr,
        )
    else:
        print(
            f"  ! the list is incomplete: roughly {age:.0f} days of advisories are "
            "missing. Run `valvur update`.",
            file=sys.stderr,
        )


def _ref_refused(workspace: Path, out: Path | None) -> str | None:
    """Why `scan --ref` cannot write where it was told (R50.2). The Workspace's own
    Results Folder is of the working tree: a commit's result there would be read as it."""
    if out is None:
        return ("--ref needs --out DIR: the result of a commit's tree is never written "
                "into the workspace, whose own result is of the working tree")
    own = workspace / _gate.RESULTS_DIR
    if out == workspace or out == own or own in out.parents:
        return (f"--out {out} is the workspace's own Results Folder, which is of the "
                "working tree; give --ref a directory of its own")
    return None


def _one_line(text: str) -> str:
    """A multi-line message as one line, each line but the last ended as a sentence;
    the last is often a command to copy, and keeps no stop."""
    parts = [line.strip() for line in text.splitlines() if line.strip()]
    return " ".join([*(part if part.endswith((".", ":", ";", "!", "?")) else part + "."
                       for part in parts[:-1]), *parts[-1:]])


def run(args: argparse.Namespace, runner=None) -> int:
    """Scan, print what a person at a terminal needs, and exit 0 unless the run failed."""
    cancellation = service.Cancellation()
    stop_on_interrupt(cancellation)

    # deferred: startup; each command loads only what it runs.
    from ..runner import ImagePullFailed, NoContainerRuntime, unsupported_platform_warning

    if warning := unsupported_platform_warning():
        print(warning, file=sys.stderr)

    workspace = Path(args.path).resolve()
    profile = _profiles.OFFLINE if getattr(args, "offline", False) else args.profile

    def progress(event: Event) -> None:
        # The CLI prints its own per-Scanner lines already; what is worth a line here
        # is a first run fetching — the image (23.2.4), the database and the index
        # (24.1) — which otherwise looks like a hang.
        if event.kind in (Kind.FETCH_STARTED, Kind.FETCH_ENDED):
            print(f"  {event}", file=sys.stderr)

    out = Path(args.out).resolve() if getattr(args, "out", None) else None
    ref = getattr(args, "ref", None)
    if ref is not None and (refused := _ref_refused(workspace, out)):
        print(f"  ! {refused}", file=sys.stderr)
        return 2
    try:
        run = service.run_scan(
            workspace, runner=runner, cancellation=cancellation, profile=profile,
            on_progress=progress, jobs=args.jobs, budget_s=args.budget,
            sbom=getattr(args, "sbom", False), fresh=bool(getattr(args, "fresh", False)),
            out=out, ref=ref)
    except _reftree.NotResolved as unresolved:
        print(f"  ! {unresolved}", file=sys.stderr)
        return 2
    except _locking.Busy as busy:
        # An expected condition, not a crash. A traceback here would read as a bug in
        # valvur when it is a second scan doing exactly what it should.
        print(f"  ! {busy}", file=sys.stderr)
        return 1
    except (ImagePullFailed, NoContainerRuntime) as missing:
        # A precondition, said in one line as `update` says it, and non-zero: the
        # cloud pre-flight met a traceback here for an image that could not be pulled.
        print(f"  ! {_one_line(str(missing))}", file=sys.stderr)
        return 1

    for failure in run.failures:
        print(f"  ! {failure.tool} did not complete: {failure.reason}")
    if run.failures:
        print("  ! this scan is INCOMPLETE")

    # A scan fetches absent data and refreshes stale data itself (24.1, ADR-0025),
    # so these warn only when it could not: `fetch = "never"`, or a fetch that failed.
    warn_if_database_stale(run)
    warn_if_name_index_stale(run)

    # Active first, and counted separately (task 19.C.1). This line used to read
    # `findings: 4 finding(s)` for a scan whose four Findings were all accepted risks
    # recorded in a committed file — indistinguishable from four live problems, to the
    # reader most likely to act on it.
    parts = [f"{len(run.active)} active"]
    if run.suppressed:
        parts.append(f"{len(run.suppressed)} suppressed")
    if run.coverage_notes:
        parts.append(f"{len(run.coverage_notes)} not covered")
    print(f"{run.status}: {', '.join(parts)}")

    for note in run.coverage_notes:
        # Named in the terminal, not only in a file. This is the sentence that says
        # the scan could not help with part of the repository, and a reader who never
        # opens SUMMARY.md would otherwise see a bare "clean". A licence statement
        # is the other kind of note (23.5.5): could not read, rather than did not.
        label = "not checked" if note.rule in _coverage.DOUBT_RULES else "could not read"
        print(f"  · {label}: {note.title.replace(' were not checked for existence', '')}")

    for path, reason in run.not_read[:8]:
        # What the File Set left out, with why (R1.4, R3.9): a first-party
        # `mypkg/build/` once went unread and unnamed.
        print(f"  · not read: {path} ({reason})")
    if len(run.not_read) > 8:
        print(f"  · not read: {len(run.not_read) - 8} more, listed in run.json")

    print(f"results: {(out or workspace) / '.security-scan'}")

    # Findings never fail the run (N3.2). Only a failed Scan Run exits non-zero.
    return 0
