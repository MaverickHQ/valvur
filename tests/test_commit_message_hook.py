"""The commit hook and the builder agree on a phase commit's subject (04, Requirement 11).

The seam is the hook itself, `.githooks/commit-msg`, run on a message file as git
runs it. A phase closes with `<NN>: phase <n>: <title>`, which the builder looks
for; every other subject still needs a Conventional Commits type.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parents[1] / ".githooks" / "commit-msg"


def _hook(tmp_path: Path, subject: str) -> int:
    message = tmp_path / "COMMIT_EDITMSG"
    message.write_text(subject + "\n\nA body.\n", encoding="utf-8")
    return subprocess.run([str(HOOK), str(message)], capture_output=True, check=False).returncode


def test_a_phase_subject_passes_the_hook(tmp_path):
    assert _hook(tmp_path, "04: phase 1: the hook") == 0
    assert _hook(tmp_path, "05: phase 12: nothing else moved") == 0


@pytest.mark.parametrize("subject", [
    "update things",
    "4: phase 1: x",            # NN is two digits
    "04: phase one: x",         # the phase is a number
    "04: phase 1:",             # a title is needed
    "004: phase 1: x",
])
def test_a_subject_with_no_type_is_still_refused(tmp_path, subject):
    assert _hook(tmp_path, subject) == 1


def test_a_conventional_subject_passes_as_before(tmp_path):
    assert _hook(tmp_path, "feat(r1.1): x") == 0
    assert _hook(tmp_path, "chore(r9): close phase R9, the Score") == 0
