"""The image's key: one digest of everything its build reads.

CI built the image from nothing in every run, 641 s on amd64 on 2026-12-26, whether or
not the change touched anything the image is made of. `scripts/ci_reuse.py key` names
what the build reads in one digest, so a run can tell that an image already built is
the one it would build. A key that left an input out would let yesterday's image stand
for today's tree, so these tests move each input and watch the key, and hold the list
against the Dockerfile's own `COPY` lines.

The commit's time is one of the inputs: the build stamps it on every file in every
layer. A run's own commit time is different in every run, so the build takes the time
of the newest commit that changed an input instead. That is still a property of the
commit, the same wherever it is checked out with its history, and it is in the key.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "ci_reuse.py"

#: A tree with every file the key reads, each a line long.
TREE = {
    "Dockerfile": "FROM scratch\n",
    "rules/one.yaml": "rules: []\n",
    "src/valvur/__init__.py": "\n",
    "src/valvur/checks/one.py": "x = 1\n",
    "requirements-checkov.txt": "checkov==1\n",
    "requirements-zizmor.txt": "zizmor==1\n",
    "NOTICE": "notice\n",
    "docker-bake.hcl": 'target "dev" {}\n',
    ".dockerignore": ".git\n",
    ".github/workflows/ci.yml": "name: ci\n",
    ".github/actions/version/action.yml": "name: version\n",
    "scripts/ci_reuse.py": "# the key's own code\n",
    "README.md": "read me\n",
    "tests/test_one.py": "def test_one(): pass\n",
}
INPUTS = sorted(set(TREE) - {"README.md", "tests/test_one.py"})


def _script():
    spec = importlib.util.spec_from_file_location("ci_reuse", SCRIPT)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["ci_reuse"] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def _git(tree: Path, *arguments: str, at: int | None = None) -> str:
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(tree),
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    if at is not None:
        env |= {"GIT_AUTHOR_DATE": f"@{at} +0000", "GIT_COMMITTER_DATE": f"@{at} +0000"}
    return subprocess.run(
        ["git", "-C", str(tree), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", *arguments],
        env=env, capture_output=True, text=True, check=True).stdout.strip()


def _commit(tree: Path, changes: dict[str, str], at: int) -> None:
    for name, text in changes.items():
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(tree, "add", "-A")
    _git(tree, "commit", "-q", "-m", "change", at=at)


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _commit(root, TREE, at=1_000_000)
    return root


def test_the_key_is_one_digest_and_the_same_for_the_same_tree(tree):
    script = _script()
    key = script.image_key(tree, "amd64", "1.2.3")

    assert re.fullmatch(r"[0-9a-f]{64}", key)
    assert script.image_key(tree, "amd64", "1.2.3") == key


def test_the_architecture_and_the_version_label_are_in_the_key(tree):
    script = _script()
    key = script.image_key(tree, "amd64", "1.2.3")

    assert script.image_key(tree, "arm64", "1.2.3") != key
    assert script.image_key(tree, "amd64", "1.2.4") != key


@pytest.mark.parametrize("name", INPUTS)
def test_a_change_to_any_file_the_build_reads_moves_the_key(tree, name):
    script = _script()
    before = script.image_key(tree, "amd64", "1.2.3")

    (tree / name).write_text(TREE[name] + "# changed\n", encoding="utf-8")

    assert script.image_key(tree, "amd64", "1.2.3") != before


def test_a_file_added_to_what_the_image_copies_moves_the_key(tree):
    script = _script()
    before = script.image_key(tree, "amd64", "1.2.3")

    (tree / "rules" / "two.yaml").write_text("rules: []\n", encoding="utf-8")

    assert script.image_key(tree, "amd64", "1.2.3") != before


def test_a_change_to_nothing_the_build_reads_leaves_the_key(tree):
    script = _script()
    before = script.image_key(tree, "amd64", "1.2.3")

    _commit(tree, {"README.md": "read me again\n", "tests/test_two.py": "\n"}, at=2_000_000)

    assert script.image_key(tree, "amd64", "1.2.3") == before


def test_the_time_is_the_newest_commits_that_changed_what_the_image_holds(tree):
    script = _script()
    assert script.epoch(tree) == "1000000"

    # A commit that changes nothing in the image leaves the time, as it leaves the image.
    _commit(tree, {"README.md": "more\n", ".github/workflows/ci.yml": "name: ci2\n"},
            at=2_000_000)
    assert script.epoch(tree) == "1000000"

    # One that changes a file the image holds moves it, and the key with it.
    before = script.image_key(tree, "amd64", "1.2.3")
    _commit(tree, {"src/valvur/checks/one.py": "x = 2\n"}, at=3_000_000)
    assert script.epoch(tree) == "3000000"
    (tree / "src/valvur/checks/one.py").write_text("x = 1\n", encoding="utf-8")
    _commit(tree, {}, at=4_000_000)
    # The same files as at first, at another time: another image, and another key.
    assert script.epoch(tree) == "4000000"
    assert script.image_key(tree, "amd64", "1.2.3") != before


def test_a_checkout_without_its_history_takes_its_own_commits_time(tree, tmp_path):
    """A shallow checkout cannot say when an input last changed. Its commit's own time is
    in no other run's key, so nothing is reused on a wrong answer."""
    script = _script()
    _commit(tree, {"README.md": "later\n"}, at=5_000_000)
    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{tree}", str(shallow))

    assert script.epoch(tree) == "1000000"
    assert script.epoch(shallow) == "5000000"


def test_the_command_prints_the_key_and_gives_it_with_the_time_to_the_job(tree, tmp_path,
                                                                           monkeypatch, capsys):
    script = _script()
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.chdir(tree)

    assert script.main(["key", "arm64", "1.2.3"]) == 0

    key = script.image_key(tree, "arm64", "1.2.3")
    assert output.read_text().splitlines() == [f"key={key}", "epoch=1000000"]
    printed = capsys.readouterr().out
    assert key in printed and "1000000" in printed


def _copied() -> set[str]:
    """What the Dockerfile copies from the build's context: every `COPY` and `ADD` that
    names no other stage."""
    sources = set()
    for line in (REPO / "Dockerfile").read_text(encoding="utf-8").splitlines():
        if re.match(r"(COPY|ADD)\s", line) and "--from=" not in line:
            sources |= set(line.split()[1:-1])
    return sources


def test_everything_the_dockerfile_copies_is_in_the_key():
    """The list the key reads, held against the Dockerfile itself: a `COPY` added there
    and not here would be an input the key does not see."""
    script = _script()
    inputs = {path.relative_to(REPO).as_posix() for path in script.image_inputs(REPO).values()}

    assert _copied() and _copied() <= inputs, sorted(_copied() - inputs)
    assert {"docker-bake.hcl", ".dockerignore"} <= inputs


def test_the_build_reads_the_context_through_copy_alone():
    """A bind mount, a secret or `ADD` of an address would be an input no `COPY` line
    shows, and the key would not hold it."""
    dockerfile = "\n".join(line for line in (REPO / "Dockerfile").read_text().splitlines()
                           if not line.lstrip().startswith("#"))

    assert "--mount=" not in dockerfile
    assert not re.search(r"(?m)^ADD\s", dockerfile)


def test_how_the_image_is_built_is_in_the_key_too():
    """The workflow holds the build's command and its builder's version; the bake file
    holds the arguments; this script holds the key itself."""
    script = _script()

    assert set(script.PROCEDURE) == {".github/workflows/ci.yml", "scripts/ci_reuse.py",
                                     ".github/actions/version/action.yml"}
    for name in script.PROCEDURE:
        assert (REPO / name).is_file(), name
