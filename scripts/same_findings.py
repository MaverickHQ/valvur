#!/usr/bin/env python3
"""Do a published valvur and this tree report the same? (04, Requirement 8.3 and 8.7)

    python scripts/same_findings.py --released 1.7.0 --workspaces ~/.cache/valvur/acceptance

For each Workspace of the acceptance set, the directories with an `expected.toml` as
`scripts/acceptance.py` prepares them, the published valvur scans first and the tree's
second, each with `--fresh` and its own `--out`, on one cache. What the two wrote is then
compared: every Fingerprint, each Finding's tier (active or inventory, ADR-0033) and the
Workspace's Status. Nothing is written into a Workspace.

One copy of the data: the published valvur fetches what is absent or stale, and the
tree's then finds it current. If the tree's scan fetched anything all the same, the two
read different data, and that Workspace's comparison is void and reported as a
difference.

One line for each Workspace, the differences under it, and one closing line. Exit 0 when
every Workspace is the same from both, 1 on any difference, 2 when nothing could be
compared. A release that is not published is waited for, never stood in for by a build of
its tag (Requirement 8.7): the script says what it waits for and ends 2.

Not a test in the suite: it needs the published image, the network and ten minutes.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import acceptance  # noqa: E402
import pypi_facts  # noqa: E402

Scan = Callable[[Path, Path], None]


def published(version: str) -> str | None:
    """None when the release can be installed, or what the comparison waits for.

    PyPI is asked, and the registry is not: the release puts the image's version tag in
    place before it uploads the wheel, so a wheel on PyPI has its image.
    """
    try:
        found = pypi_facts._get(f"{pypi_facts.PYPI}/pypi/valvur/{version}/json")
    except pypi_facts.Unreadable as error:
        return f"PyPI did not say whether valvur {version} is published ({error})"
    return None if found else f"valvur {version} is not on PyPI yet"


def sides(version: str, work: Path) -> dict[str, Scan]:
    """The two valvurs, each as `scan(workspace, out)`: the published wheel in an
    environment of its own with its own image, and this tree's with the image the
    caller named."""
    environment = work / "released"
    subprocess.run(["uv", "venv", "-q", str(environment)], check=True)  # noqa: S603
    subprocess.run(["uv", "pip", "install", "-q",  # noqa: S603
                    "--python", str(environment / "bin" / "python"), f"valvur=={version}"],
                   check=True)
    # The published valvur runs its own image, whatever this tree's is.
    its_own = {name: value for name, value in os.environ.items() if name != "VALVUR_IMAGE"}

    def released(workspace: Path, out: Path) -> None:
        subprocess.run([str(environment / "bin" / "valvur"), "scan", str(workspace),  # noqa: S603
                        "--fresh", "--out", str(out)],
                       check=False, capture_output=True, env=its_own, cwd=work)

    def head(workspace: Path, out: Path) -> None:
        subprocess.run([sys.executable, "-c",  # noqa: S603 — this interpreter, the CLI
                        "from valvur.cli import main; raise SystemExit(main())",
                        "scan", str(workspace), "--fresh", "--out", str(out)],
                       check=False, capture_output=True)

    return {"released": released, "head": head}


def _read(out: Path) -> dict | None:
    try:
        return json.loads((out / ".security-scan" / "findings.json").read_text("utf-8"))
    except (OSError, ValueError):
        return None


def _tier(finding: dict) -> str:
    return "inventory" if finding.get("inventory") else "active"


def differences(released: dict | None, head: dict | None, version: str) -> list[str]:
    """What the two results disagree on, one line each; none when they are the same."""
    was, now = f"valvur {version}", "this tree"
    absent = [f"{who} wrote no result" for who, result in ((was, released), (now, head))
              if result is None]
    if released is None or head is None:
        return absent
    found = []
    if fetched := sorted({str(record.get("what")) for record in head.get("fetched") or []}):
        found.append(f"{now} fetched {', '.join(fetched)} after {was} scanned: "
                     "the two read different data")
    if released.get("status") != head.get("status"):
        found.append(f"the Status is {released.get('status')} from {was} "
                     f"and {head.get('status')} from {now}")
    before = {finding["fingerprint"]: finding for finding in released["findings"]}
    after = {finding["fingerprint"]: finding for finding in head["findings"]}
    for fingerprint in sorted(set(before) | set(after)):
        finding = before.get(fingerprint) or after[fingerprint]
        named = f"{fingerprint} ({finding.get('rule')} in {finding.get('path')})"
        if fingerprint not in after:
            found.append(f"only {was} reports {named}")
        elif fingerprint not in before:
            found.append(f"only {now} reports {named}")
        elif _tier(before[fingerprint]) != _tier(after[fingerprint]):
            found.append(f"{named} is {_tier(before[fingerprint])} from {was} "
                         f"and {_tier(after[fingerprint])} from {now}")
    return found


def main(argv: list[str] | None = None, *, published=published, sides=sides) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--released", required=True, metavar="VERSION",
                        help="the published valvur to compare with, for example 1.7.0")
    parser.add_argument("--workspaces", required=True, type=Path, metavar="DIR",
                        help="the acceptance set: each directory with an expected.toml")
    args = parser.parse_args(argv)
    version = args.released

    if waits := published(version):
        print(f"same findings: waiting: {waits}; nothing was compared")
        return 2
    workspaces = acceptance.discover(args.workspaces)
    if not workspaces:
        print(f"same findings: no Workspace with an expected.toml under {args.workspaces}")
        return 2

    differ = 0
    with tempfile.TemporaryDirectory(prefix="valvur-same-findings-") as folder:
        work = Path(folder)
        scan = sides(version, work)
        for name, workspace in workspaces.items():
            results = {}
            # The published valvur first: what it fetches, the tree's finds current.
            for side in ("released", "head"):
                out = work / side / name
                out.mkdir(parents=True)
                scan[side](workspace, out)
                results[side] = _read(out)
            found = differences(results["released"], results["head"], version)
            if found:
                differ += 1
                print(f"same findings: {name}: DIFFERS")
                for line in found:
                    print(f"  {line}")
            else:
                findings = results["head"]["findings"]
                active = sum(1 for finding in findings if _tier(finding) == "active")
                print(f"same findings: {name}: the same: {len(findings)} Fingerprints, "
                      f"{active} active, Status {results['head']['status']}")
    if differ:
        print(f"same findings: {differ} of {len(workspaces)} Workspaces differ between "
              f"valvur {version} and this tree")
        return 1
    print(f"same findings: {len(workspaces)} Workspaces, valvur {version} and this tree "
          "report the same")
    return 0


if __name__ == "__main__":
    sys.exit(main())
