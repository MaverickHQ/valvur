"""What more than one command uses."""

from __future__ import annotations

import argparse
from pathlib import Path


def workspace(value: str) -> str:
    """The `path` argument's type (R1.2): an existing directory, or a usage
    error at parse time. On a shell a relative path means the current
    directory, as it always has; nothing is created for a path that is wrong."""
    # deferred: startup; each command loads only what it runs.
    from ..operations import Refusal, resolve_workspace

    try:
        return str(resolve_workspace(str(Path(value).resolve())))
    except Refusal as refused:
        raise argparse.ArgumentTypeError(str(refused)) from None


def print_cache(*, clear: bool, prune: bool = False) -> int:
    # deferred: startup; each command loads only what it runs.
    from .. import cache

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
        prune_cache(cache)
    if not clear:
        return 0
    removed = cache.clear()
    print(f"cleared: {', '.join(removed) or 'nothing (already empty)'}")
    print("The next scan fetches what it needs; `valvur update` fetches everything now.")
    return 0


def prune_cache(cache) -> None:
    """`--prune` (28.3.7): what would go is listed before anything goes, and
    without the flag nothing ever does."""
    # deferred: startup; each command loads only what it runs.
    from .. import runner

    try:
        images = cache.local_images(runner.detect_runtime())
    except Exception as exc:   # broad: no runtime is a reason, not a failure
        images = None
        print(f"  no container runtime found ({exc}); images not pruned")
    # deferred: startup; each command loads only what it runs.
    from .. import reuse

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
