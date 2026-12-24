"""What one runtime object started, and nothing else on the machine (04, Requirement 4.4).

A test that listed every `valvur-` container, or every `-snapshot` volume, counted
another Scan Run's as its own: a second scan on the machine, or CI's other job, failed
it. A `ContainerRuntime` keeps the names it gave, so a test asks the machine about
those names alone.
"""

from __future__ import annotations

import subprocess
from typing import Any


def named(runtime: Any) -> set[str]:
    """The names this runtime object gave its Scan Containers. Empty means it started
    none, and a count of none left would then say nothing."""
    return set(runtime._names)


def present(runtime: Any) -> set[str]:
    """Of the containers this runtime object started, the ones the machine still has,
    running or stopped."""
    found: set[str] = set()
    for name in named(runtime):
        listed = subprocess.run(
            [runtime.runtime, "ps", "-a", "--filter", f"name=^{name}$", "--format", "{{.Names}}"],
            capture_output=True, text=True, check=True)
        found |= set(listed.stdout.split())
    return found


def volumes(runtime: Any) -> set[str]:
    """Of the Snapshot volumes those containers could have had, the ones still there.
    A volume carries no label, so it is found by its container's own name."""
    found: set[str] = set()
    for name in named(runtime):
        listed = subprocess.run(
            [runtime.runtime, "volume", "ls", "-q", "--filter", f"name=^{name}-snapshot$"],
            capture_output=True, text=True, check=True)
        found |= set(listed.stdout.split())
    return found
