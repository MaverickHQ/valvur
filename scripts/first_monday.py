"""Whether a scheduled run is the one of its month's first Monday (R16.3, D34).

    python3 scripts/first_monday.py [--now 2026-12-08T00:10:00Z]

`refresh.yml` wakes every Monday at 05:23 UTC and acts on the first of the month. Cron
cannot say *the first Monday*, so its first step let the first seven days of the month
through, by the clock's own day. GitHub starts this repository's schedules late: of the
refresh's twelve scheduled runs to 2026-12-21 the latest started at 22:48 UTC, 17 hours 25
minutes after its cron time and 72 minutes before midnight. A run for Monday the 7th that
started after midnight would have read the 8th and done nothing, with nothing to say so,
and one for Monday the 31st would have read the 1st and acted a week early.

So the run is judged by the Monday it was scheduled for: the Monday of the week it started
in. A scheduled run never starts before its cron time, so on a Monday that is the day
itself, and a run up to six days late is still its own Monday's.

Prints `true` or `false`. Exit 0. Standard library only.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta


def scheduled_monday(now: datetime) -> datetime:
    """The Monday of the week `now` is in, in UTC, as GitHub reads a cron."""
    now = now.astimezone(UTC)
    return now - timedelta(days=now.weekday())


def is_first_monday(now: datetime) -> bool:
    return scheduled_monday(now).day <= 7


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--now", help="the moment the run started, ISO 8601; default: now")
    args = parser.parse_args(argv)
    now = (datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now
           else datetime.now(UTC))
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    print("true" if is_first_monday(now) else "false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
