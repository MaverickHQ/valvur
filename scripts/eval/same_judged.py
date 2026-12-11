#!/usr/bin/env python3
"""Are the judged Findings the same? For a Scanner upgrade (R53.5, the owner 2026-11-24).

    python3 scripts/eval/same_judged.py before/score.json after/score.json \\
        [--goldens before.json after.json]

Each report is one `scripts/eval.py --out` wrote. The Score's ratchet compares scores, and
a score can rise because a Scanner reads less: measured on 2026-11-24, Opengrep 2.0.0 left
`tests/`, `build/`, `dist/` and `vendor/` unread and the Score went from 76.8 to 77.5,
since the false findings that vanished were in directories no longer read. So an upgrade
is accepted here on what was judged:

- each rule's true and false counts on the maintained corpus, and Checkov's and zizmor's;
- each Scanner's count of Findings on the corpus, judged or not;
- with `--goldens`, the paths a Scanner's golden output says it scanned.

Any difference is named, a fall and a rise alike: a new Finding needs a label and a missing
one needs a reason, and neither is this script's to give. Exit 0 when nothing differs, 1
when something does, 2 when a report or a golden cannot be read. Standard library alone.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TRACK = "real-code-precision"


class Unreadable(ValueError):
    pass


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Unreadable(f"{path}: {error}") from error
    if not isinstance(data, dict):
        raise Unreadable(f"{path}: not a JSON object")
    return data


def _track(report: dict, path: Path) -> dict:
    track = (report.get("tracks") or {}).get(TRACK)
    if not isinstance(track, dict) or "by_rule" not in track:
        raise Unreadable(f"{path}: no `{TRACK}` track with its rules")
    return track


def _rules(rows: object) -> dict[tuple[str, str], tuple[int, int]]:
    if not isinstance(rows, list):
        return {}
    return {(str(row["scanner"]), str(row["rule"])): (int(row["tp"]), int(row["fp"]))
            for row in rows if isinstance(row, dict)}


def _said(counts: tuple[int, int] | None) -> str:
    return "none" if counts is None else f"{counts[0]} true and {counts[1]} false"


def differences(before: dict, after: dict) -> list[str]:
    """Each way the two tracks' judged Findings differ, as a sentence."""
    found = []
    for title, key in (("", "by_rule"), ("hygiene: ", "hygiene")):
        old, new = _rules(before.get(key)), _rules(after.get(key))
        for scanner, rule in sorted(set(old) | set(new)):
            if old.get((scanner, rule)) != new.get((scanner, rule)):
                found.append(f"{title}{scanner} {rule}: {_said(old.get((scanner, rule)))} "
                             f"before, {_said(new.get((scanner, rule)))} after")
    old_by, new_by = before.get("by_scanner") or {}, after.get("by_scanner") or {}
    for scanner in sorted(set(old_by) | set(new_by)):
        was = (old_by.get(scanner) or {}).get("findings")
        now = (new_by.get(scanner) or {}).get("findings")
        if was != now:
            found.append(f"{scanner}: {was} Findings on the corpus before, {now} after")
    return found


def scanned(before: dict, after: dict) -> list[str]:
    """Each path one golden scanned and the other did not."""
    old = set((before.get("paths") or {}).get("scanned") or [])
    new = set((after.get("paths") or {}).get("scanned") or [])
    return ([f"no longer scanned: {path}" for path in sorted(old - new)]
            + [f"newly scanned: {path}" for path in sorted(new - old)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--goldens", nargs=2, type=Path, metavar=("BEFORE", "AFTER"),
                        help="a Scanner's golden output before and after")
    args = parser.parse_args(argv)
    try:
        old, new = _read(args.before), _read(args.after)
        found = differences(_track(old, args.before), _track(new, args.after))
        if args.goldens:
            found += scanned(_read(args.goldens[0]), _read(args.goldens[1]))
    except Unreadable as error:
        print(f"same judged: {error}", file=sys.stderr)
        return 2
    if not found:
        print("same judged: the same judged Findings, rule for rule and Scanner for Scanner")
        return 0
    for line in found:
        print(f"  {line}")
    was, now = old.get("score"), new.get("score")
    if isinstance(was, (int, float)) and isinstance(now, (int, float)) and now > was:
        print(f"same judged: the Score rose, {was} to {now}, and that is no answer: a "
              "Scanner that reads less reports fewer false findings")
    print(f"same judged: {len(found)} difference(s). Each needs a label or a reason "
          "before the upgrade is accepted.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
