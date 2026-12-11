"""Record the README's screens: the CLI's own output on the acceptance set (R53.10).

Writes `docs/media/<screen>.txt`, one file a screen: each command as it was typed, then
what the CLI printed for it. `scripts/media/compose.py` sets those files as the README's
images, so nothing a reader sees there was written by hand, and running this again
records them again. A workspace's path on this machine is written as `~/acceptance-<n>`,
so a screen holds no path of the machine that made it.

    uv run python scripts/media/capture.py [--out docs/media]

It needs what a scan needs: a container runtime, the image and the data.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent


@dataclass(frozen=True)
class Step:
    """One CLI command. `shown=False` runs it to set the scene and keeps it off the
    screen; `grep` shows it piped to `grep` for that text and keeps the lines that
    hold it, as `grep` would."""
    args: tuple[str, ...]
    shown: bool = True
    grep: str | None = None


@dataclass(frozen=True)
class Screen:
    """The acceptance repository a screen is recorded in, by number, and its steps."""
    repository: str
    steps: tuple[Step, ...]


#: The README's screens, in the order its reel plays them.
SCREENS = {
    # Before an install: a real name, one a character from it, and one no registry has.
    "check": Screen("2", (Step(("check", "pip", "requests", "reqeusts", "aws-helper-sdk")),)),
    # What ranks first in a project an agent wrote: its instruction files.
    "findings": Screen("2", (Step(("scan", "."), shown=False),
                             Step(("findings", "--limit", "3")))),
    # A lockfile that pins a package published as malicious, and the gate for CI.
    "gate": Screen("8", (Step(("scan", ".")), Step(("gate",)))),
    # What a scan sent anywhere.
    "offline": Screen("8", (Step(("scan", ".")), Step(("status",), grep="left this machine"))),
}


def shown_as(workspace: Path) -> str:
    """How a workspace is named on a screen, wherever it was scanned."""
    return f"~/{workspace.name}"


def neutral(text: str, workspace: Path) -> str:
    """The text with this machine's paths written as the reader's would be."""
    for real in sorted({str(workspace), str(workspace.resolve())}, key=len, reverse=True):
        text = text.replace(real, shown_as(workspace))
    return text.replace(str(Path.home()), "~").rstrip() + "\n"


def record(screen: Screen, workspace: Path) -> str:
    """The screen's text: each shown command behind its prompt, then its stdout.
    Stdout alone: progress goes to stderr and depends on this machine's cache. Without
    `GITHUB_ACTIONS`: under it the gate prints workflow annotations, not a terminal's lines."""
    out = []
    env = {name: value for name, value in os.environ.items() if name != "GITHUB_ACTIONS"}
    for step in screen.steps:
        done = subprocess.run(  # noqa: S603 — this interpreter, the CLI
            [sys.executable, "-c", "from valvur.cli import main; raise SystemExit(main())",
             *step.args], cwd=workspace, env=env, capture_output=True, text=True,
            check=False)
        if not step.shown:
            continue
        typed, printed = "valvur " + " ".join(step.args), neutral(done.stdout, workspace)
        if step.grep is not None:
            typed += f" | grep '{step.grep}'"
            printed = "".join(line + "\n" for line in printed.splitlines()
                              if step.grep in line)
        out.append(f"{shown_as(workspace)} $ {typed}\n{printed}")
    return "".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", type=Path, default=REPO / "docs" / "media")
    args = parser.parse_args(argv)
    sys.path.insert(0, str(REPO / "scripts" / "acceptance"))
    import generate  # type: ignore[import-not-found]

    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        for name, screen in SCREENS.items():
            [source] = generate.build(Path(scratch) / name, screen.repository).values()
            # Renamed, not copied: git's background maintenance may still hold a lock
            # file in the new repository, which a copy can find and then miss.
            workspace = source.rename(Path(scratch) / name / f"acceptance-{screen.repository}")
            shutil.rmtree(workspace / ".security-scan", ignore_errors=True)
            (args.out / f"{name}.txt").write_text(record(screen, workspace), encoding="utf-8")
            print(f"wrote {name}.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
