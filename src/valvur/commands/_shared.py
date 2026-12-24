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
