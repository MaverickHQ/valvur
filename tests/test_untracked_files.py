"""An untracked file changes no result (04, Requirement 4.1).

A developer's notes under `docs/`, a scratch folder under `tests/` or `.github/`: none is
the repository's, and a test that walked the disk failed on that machine alone. The
tests that read those folders read git's list. Each is run here on a small repository
that holds one file git tracks and one it does not, both of which the test would refuse.
An untracked `tests/test_*.py` is the exception: it is a test, and pytest runs it.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from tracked import files


def _git(cwd: Path, *args: str) -> None:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args],
                   cwd=cwd, env=env, capture_output=True, text=True, check=True)


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """A repository with one tracked file under each folder, and an untracked folder
    beside each that git neither holds nor ignores."""
    root = tmp_path / "repository"
    for name, text in {
        "Dockerfile": "FROM base:1.2-alpine@sha256:" + "a" * 64 + "\n",
        "README.md": "# r\n",
        "docs/README.md": "[adr](adr/)\n",
        "docs/adr/0001.md": "# one\n",
        "scripts/held.sh": "echo held\n",
        "tests/test_held.py": "X = 1\n",
        ".github/workflows/held.yml": "name: held\n",
        # Untracked: each would fail the test that reads its folder.
        "docs/notes/draft.md": "[gone](nowhere.md)\n",
        "tests/scratch/t.py": 'BASE = "base:1.2-alpine"\n',
        ".github/scratch/w.yml": "run: echo x > .github/image-accepted.yaml\n",
    }.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "add", "Dockerfile", "README.md", "docs/README.md", "docs/adr", "scripts",
         "tests/test_held.py", ".github/workflows")
    _git(root, "commit", "-q", "-m", "held")
    return root


def test_the_files_of_a_repository_are_the_ones_git_holds(repository):
    names = [p.relative_to(repository).as_posix() for p in files(repository)]
    assert names == [".github/workflows/held.yml", "Dockerfile", "README.md", "docs/README.md",
                     "docs/adr/0001.md", "scripts/held.sh", "tests/test_held.py"]
    assert [p.name for p in files(repository, "docs")] == ["README.md", "0001.md"]


def test_a_file_added_and_not_yet_committed_is_held_and_a_deleted_one_is_not(repository):
    (repository / "docs" / "new.md").write_text("# new\n", encoding="utf-8")
    _git(repository, "add", "docs/new.md")
    (repository / "docs" / "adr" / "0001.md").unlink()
    assert [p.name for p in files(repository, "docs")] == ["README.md", "new.md"]


def test_a_tree_that_is_no_repository_is_read_from_the_disk(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "a.md").write_text("a\n", encoding="utf-8")
    assert [p.name for p in files(tmp_path, "docs")] == ["a.md"]


def test_the_unit_suite_ignores_untracked_files(repository):
    from test_documents import _documents, _folders
    from test_image_gate import _writes_of_the_accepted_file
    from test_no_moving_target import moving

    assert [p.name for p in _folders(repository / "docs")] == ["adr"]
    assert "draft.md" not in {p.name for p in _documents(repository)}
    assert _writes_of_the_accepted_file(repository) == []
    assert moving(repository, {}) == []
