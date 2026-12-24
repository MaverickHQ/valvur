"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import gate as _gate
from . import locking as _locking
from . import reftree as _reftree
from . import service
from .commands import check, scan
from .commands._shared import workspace as _workspace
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


def _print_cache(*, clear: bool, prune: bool = False) -> int:
    # deferred: startup; each command loads only what it runs.
    from . import cache

    root = cache.root()
    print(f"cache: {root}")
    entries = cache.inventory()
    for entry in entries:
        if not entry.present:
            # Absent is not the same thing twice (29.3.2): the KEV copy is a
            # fresher copy of what the image carries; the data is a first-scan
            # fetch.
            means = (cache.KEV_ABSENT_MEANS if entry.name == "kev"
                     else cache.OSV_ABSENT_MEANS if entry.name == "osv"
                     else "none yet: a scan keeps Trivy's and OSV-Scanner's results "
                     "here, to reuse while nothing they read changes"
                     if entry.name == "reuse"
                     else f"the first scan fetches it ({cache.fetch_note(entry.name)})")
            print(f"  {entry.name:<9} absent — {means}")
            continue
        age = f"{entry.age_days:.1f} days old" if entry.age_days is not None else "age unknown"
        notes = [entry.detail] if entry.detail else []
        if entry.name in cache.FETCH_MB:
            notes.append(cache.fetch_note(entry.name))
        if entry.name == "kev":
            notes.append(cache.KEV_PRESENT_MEANS)
        detail = f" — {' · '.join(notes)}" if notes else ""
        print(f"  {entry.name:<9} {cache.human_size(entry.size):>9}  {age}{detail}")
    print(f"  {'total':<9} {cache.human_size(sum(e.size for e in entries)):>9}")
    if prune:
        _prune_cache(cache)
    if not clear:
        return 0
    removed = cache.clear()
    print(f"cleared: {', '.join(removed) or 'nothing (already empty)'}")
    print("The next scan fetches what it needs; `valvur update` fetches everything now.")
    return 0


def _prune_cache(cache) -> None:
    """`--prune` (28.3.7): what would go is listed before anything goes, and
    without the flag nothing ever does."""
    # deferred: startup; each command loads only what it runs.
    from . import runner

    try:
        images = cache.local_images(runner.detect_runtime())
    except Exception as exc:   # broad: no runtime is a reason, not a failure
        images = None
        print(f"  no container runtime found ({exc}); images not pruned")
    # deferred: startup; each command loads only what it runs.
    from . import reuse

    superseded = cache.superseded_images(images) if images is not None else []
    strays = cache.stray_index_files()
    stale = reuse.superseded()
    if not superseded and not strays and not stale:
        print("prune: nothing to prune — only this shim's image, the files the index "
              "names, and reused results that can still match")
        return
    for reference in superseded:
        print(f"  removing image {reference}")
    for path in strays:
        print(f"  removing file {path}")
    for path in stale:
        print(f"  removing reused result {path}")
    removed_images, removed_files = cache.prune(images)
    removed_files += reuse.prune()
    print(f"pruned: {len(removed_images)} image{'' if len(removed_images) == 1 else 's'}, "
          f"{len(removed_files)} file{'' if len(removed_files) == 1 else 's'}")


def _ensure_image_for_update(runner) -> bool:
    # deferred: startup; each command loads only what it runs.
    from . import updating

    return updating.ensure_image(runner, print)


def _print_suppression(args) -> int:
    """Print a suppression block. We never write the file (F8.7) — but nobody will
    hand-copy a 32-character hash out of findings.json either, so we print one (F8.8).
    """
    import json
    from datetime import timedelta

    workspace = Path(args.path).resolve()
    findings_file = workspace / ".security-scan" / "findings.json"
    if not findings_file.is_file():
        print(f"No findings.json at {findings_file}. Run `valvur scan` first.")
        return 1

    findings = json.loads(findings_file.read_text(encoding="utf-8"))["findings"]
    match = next((f for f in findings if f["fingerprint"] == args.fingerprint), None)
    if match is None:
        print(f"No finding with fingerprint {args.fingerprint}.")
        print("Fingerprints are listed in .security-scan/findings.json.")
        return 1

    expires = (datetime.now(UTC).date() + timedelta(days=args.days)).isoformat()
    reason = args.reason or "TODO: say why this risk is accepted, for the reviewer."

    print("# Append to .security-scan.toml in your project root, then commit it.")
    print("# valvur does not write this file; a suppression is your decision.")
    print()
    print("[[suppress]]")
    print(f'fingerprint = "{match["fingerprint"]}"')
    print(f'rule = "{match["rule"]}"')
    print(f'path = "{match["path"]}"')
    print(f"expires = {expires}")
    print(f'reason = "{reason}"')
    print()
    # deferred: startup; each command loads only what it runs.
    from .text import cut

    print(f"# {cut(match['title'], 100)}")
    return 0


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

    update_cmd = sub.add_parser(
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

    # The same operations the MCP tools expose, so the two surfaces cannot drift
    # (F9.3). Both call valvur.operations; there is no second implementation.
    findings_cmd = sub.add_parser(
        "findings", help="The last scan's findings, filtered; one in full by --fingerprint")
    findings_cmd.add_argument("path", nargs="?", default=".", type=_workspace)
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

    explain_cmd = sub.add_parser("explain", help="Now `findings --fingerprint`")
    explain_cmd.add_argument("fingerprint")
    explain_cmd.add_argument("path", nargs="?", default=".", type=_workspace)

    status_cmd = sub.add_parser("status", help="What the last scan actually did")
    status_cmd.add_argument("path", nargs="?", default=".", type=_workspace)

    doctor_cmd = sub.add_parser(
        "doctor",
        help="Check that this machine can scan — runtime, image, database, index, "
        "SELinux, TLS trust, MCP client configuration — and say what to fix",
    )
    doctor_cmd.add_argument("path", nargs="?", default=".", type=_workspace,
                            help="Workspace to check")
    doctor_cmd.add_argument(
        "--network", action="store_true",
        help="Also probe whether the registries a first run and the full profile need "
        "are reachable (one bounded TCP connect per host). Off by default: without it "
        "doctor opens no socket.",
    )
    # deferred: startup; each command loads only what it runs.
    from .mcp.clients import CLIENTS as _CLIENTS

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

    gate_cmd = sub.add_parser(
        "gate",
        help="Exit 1 if the last scan's results should not ship: an incomplete run, a "
        "lapsed suppression, or an active finding at or above --fail-on. For CI.",
    )
    gate_cmd.add_argument("path", nargs="?", default=".", type=_workspace,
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

    suppress_cmd = sub.add_parser(
        "suppress",
        help="Print a ready-to-paste suppression block for a finding (never writes)",
    )
    suppress_cmd.add_argument("fingerprint", help="Fingerprint from findings.json")
    suppress_cmd.add_argument("path", nargs="?", default=".", type=_workspace, help="Workspace")
    suppress_cmd.add_argument("--days", type=int, default=90,
                              help="Days until the suppression expires (default: 90)")
    suppress_cmd.add_argument("--reason", default="", help="Why this risk is accepted")

    init_cmd = sub.add_parser(
        "init",
        help="Print each MCP client's block and a starter .security-scan.toml; --write "
        "writes them, never over what is there",
    )
    init_cmd.add_argument("path", nargs="?", default=".", type=_workspace,
                          help="The project")
    init_cmd.add_argument(
        "--write", action="store_true",
        help="Write what init prints: the starter .security-scan.toml when there is none, "
        "valvur into each client's file in the project, beside what is there, and the "
        "skill for Claude Code and Kiro. Never overwrites.",
    )
    # deferred: startup; each command loads only what it runs.
    from .mcp.clients import CLIENTS as _CLIENTS

    init_cmd.add_argument(
        "--client", action="append", metavar="CLIENT", choices=[c.key for c in _CLIENTS],
        help="With --write, the client whose file to write (repeatable); by default, each "
        "found here, or Claude Code.",
    )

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


def _cmd_init(args: argparse.Namespace, runner=None) -> int:
    """`init` (D10): prints; with `--write`, writes what it prints, never over what is
    there (the owner's decision, 2026-09-28)."""
    # deferred: startup; each command loads only what it runs.
    from . import initialize

    workspace = Path(args.path).resolve()
    if not getattr(args, "write", False):
        print(initialize.render(workspace), end="")
        return 0
    lines, ok = initialize.write(workspace, getattr(args, "client", None))
    print("valvur init --write, in " + str(workspace) + ":")
    for line in lines:
        print(f"  {line}")
    return 0 if ok else 1


def _cmd_mcp(args: argparse.Namespace, runner=None) -> int:
    """`mcp`: the server `valvur-mcp` runs, under the name the MCP Registry can start."""
    # deferred: startup; each command loads only what it runs.
    from .mcp import server

    return server.main([])


def _cmd_read(args: argparse.Namespace, runner=None) -> int:
    """`findings`, `explain`, `status`: the same operations the MCP tools call (F9.3)."""
    # deferred: startup; each command loads only what it runs.
    from . import operations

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


def _cmd_suppress(args: argparse.Namespace, runner=None) -> int:
    """`suppress`: a ready-to-paste block; never writes."""
    return _print_suppression(args)


def _cmd_gate(args: argparse.Namespace, runner=None) -> int:
    """`gate`: exit 1 if the last scan should not ship."""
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


def _cmd_cache(args: argparse.Namespace, runner=None) -> int:
    """`cache`, kept through 1.x (D12): `doctor` shows the inventory, and `update
    --prune` and `update --clear` tidy it."""
    print("`valvur cache` is now `valvur doctor` for what is cached, and "
          "`valvur update --prune` or `valvur update --clear` to reclaim it.",
          file=sys.stderr)
    return _print_cache(clear=args.clear, prune=args.prune)


def _cmd_doctor(args: argparse.Namespace, runner=None) -> int:
    """`doctor`: every precondition a scan needs, and `--bundle`."""
    # deferred: startup; each command loads only what it runs.
    from . import doctor as _doctor

    if getattr(args, "client", None):
        # The snippet a person pastes (29.2.2), from the one table the README
        # renders from, so the two cannot disagree.
        # deferred: startup; each command loads only what it runs.
        from .mcp import clients as _clients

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


def _cmd_update(args: argparse.Namespace, runner=None) -> int:
    """`update`: the image, the database, the KEV copy and the index, as the MCP
    tool runs them (`updating.run`); or, with --prune or --clear, tidy the cache."""
    # deferred: startup; each command loads only what it runs.
    from . import engine_host, updating

    if getattr(args, "prune", False) or getattr(args, "clear", False):
        # What `cache` did (D12): tidy the host cache, and fetch nothing.
        return _print_cache(clear=args.clear, prune=args.prune)
    path = getattr(args, "path", None)
    updated = updating.run(print, runner or engine_host.for_scan(),
                           build_index=args.build_index,
                           if_stale=getattr(args, "if_stale", False),
                           workspace=Path(path).resolve() if path else None)
    return 0 if updated.ok else 1


#: One command, one function (28.4.2): `main` was 292 lines of parsers and an
#: `if args.command ==` chain, and the only way to find `doctor`'s behaviour was
#: to read past `update`'s. A test holds this table to the parser's subcommands.
COMMANDS: dict[str, Any] = {
    "findings": _cmd_read,
    "explain": _cmd_read,
    "status": _cmd_read,
    "suppress": _cmd_suppress,
    "gate": _cmd_gate,
    "cache": _cmd_cache,
    "doctor": _cmd_doctor,
    "update": _cmd_update,
    "scan": scan,
    "init": _cmd_init,
    "check": check,
    "mcp": _cmd_mcp,
}


def main(argv: list[str] | None = None, *, runner=None) -> int:
    args = build_parser().parse_args(argv)
    return getattr(COMMANDS[args.command], "run", COMMANDS[args.command])(args, runner)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
