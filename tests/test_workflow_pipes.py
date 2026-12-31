"""R28.3: a scheduled run is red when its command fails, even when its output is piped.

GitHub runs a step's `run:` under `bash -e {0}` unless the step names a shell, and
without `pipefail` a pipeline's status is its last command's. So `cmd | tee out.txt`
succeeds whenever `tee` does, whatever `cmd` said. `corpus.yml` printed *CORPUS FAILED*
under a green step on 2026-12-24, and its passing branch then closed the issue a real
failure had opened (#343): the failure was hidden, and the tracking that R28.3 builds on
it read the run as passed. A step that pipes into `tee` sets `pipefail` itself.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from tracked import files

REPO = Path(__file__).resolve().parent.parent
YAMLS = (files(REPO, ".github/workflows", "*.yml")
         + files(REPO, ".github/actions", "*/action.yml"))


def run_blocks(text: str) -> list[tuple[int, str]]:
    """Each `run:` of a workflow or action, as (its line, its script), comments dropped."""
    lines = text.splitlines()
    blocks = []
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)(?:- )?run:\s*(.*)$", line)
        if not m:
            continue
        indent, rest = len(m.group(1)), m.group(2).strip()
        if not rest.startswith(("|", ">")):
            blocks.append((i + 1, rest))
            continue
        body = []
        for following in lines[i + 1:]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            body.append(following)
        blocks.append((i + 1, "\n".join(body)))
    return [(n, "\n".join(s for s in script.splitlines() if not s.lstrip().startswith("#")))
            for n, script in blocks]


def masked(text: str) -> list[int]:
    """The lines of the `run:`s that pipe into `tee` and do not set `pipefail`."""
    return [n for n, script in run_blocks(text)
            if re.search(r"\|\s*tee\b", script) and "pipefail" not in script]


def test_a_pipe_into_tee_without_pipefail_is_named():
    workflow = ("steps:\n"
                "  - name: judged\n"
                "    run: |\n"
                "      python judge.py | tee out.txt\n"
                "      cp out.txt kept.txt\n"
                "  - name: judged honestly\n"
                "    run: |\n"
                "      set -o pipefail\n"
                "      python judge.py | tee out.txt\n"
                "  - run: python judge.py | tee out.txt\n")

    assert masked(workflow) == [3, 10]


@pytest.mark.parametrize("path", YAMLS, ids=lambda p: str(p.relative_to(REPO)))
def test_no_step_hides_its_command_failing_behind_tee(path: Path):
    lines = masked(path.read_text(encoding="utf-8"))

    assert not lines, (f"{path.relative_to(REPO)}: the run: at line(s) {lines} pipes into "
                       "tee without `set -o pipefail`, so its command's failure is green")
