"""`scripts/check_tests.py` and the suites (04, Requirement 5; D83i).

The seam is the script, run on a temporary `tests/` folder, and a collection run on
that folder through the hook the real `conftest.py` uses.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "check_tests.py"

ONE_TEST = "def test_{name}():\n    assert True\n"


def _tree(tmp_path: Path, suites: str, *names: str) -> Path:
    """A project root with a `tests/` folder: its `suites.toml` and one test a file."""
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "suites.toml").write_text(suites, encoding="utf-8")
    for name in names:
        (tests / name).write_text(ONE_TEST.format(name=Path(name).stem), encoding="utf-8")
    return tmp_path


def _check(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), "--root", str(root)],
                          capture_output=True, text=True, check=False)


SUITES = """\
product = ["test_a.py"]
pipeline = ["test_b.py"]
documents = ["test_c.py"]
"""


def test_a_tree_with_every_file_in_one_suite_passes(tmp_path):
    done = _check(_tree(tmp_path, SUITES, "test_a.py", "test_b.py", "test_c.py"))
    assert done.returncode == 0, done.stdout + done.stderr


def test_a_file_in_no_suite_fails_and_is_named(tmp_path):
    done = _check(_tree(tmp_path, SUITES, "test_a.py", "test_b.py", "test_c.py", "test_x.py"))
    assert done.returncode == 1
    assert "tests/test_x.py: in no suite" in done.stdout
    assert "test_a.py" not in done.stdout


def test_a_file_in_two_suites_fails_and_is_named(tmp_path):
    suites = SUITES.replace('pipeline = ["test_b.py"]', 'pipeline = ["test_b.py", "test_a.py"]')
    done = _check(_tree(tmp_path, suites, "test_a.py", "test_b.py", "test_c.py"))
    assert done.returncode == 1
    assert "tests/test_a.py: in two suites, product and pipeline" in done.stdout


def test_a_listed_file_that_is_not_there_fails_and_is_named(tmp_path):
    done = _check(_tree(tmp_path, SUITES, "test_a.py", "test_b.py"))
    assert done.returncode == 1
    assert "tests/test_c.py: listed in documents, and not there" in done.stdout


def test_a_list_that_is_missing_fails_and_is_named(tmp_path):
    done = _check(_tree(tmp_path, 'product = ["test_a.py"]\n', "test_a.py"))
    assert done.returncode == 1
    assert "tests/suites.toml: no list named pipeline" in done.stdout


def test_asking_for_one_suite_runs_only_its_files(tmp_path):
    root = _tree(tmp_path, SUITES, "test_a.py", "test_b.py", "test_c.py")
    # The hook the real conftest uses, and the three markers as pyproject declares them.
    (root / "tests" / "conftest.py").write_text(
        f"import sys\nsys.path.insert(0, {str(REPO / 'tests')!r})\n"
        "from suite_marks import pytest_collection_modifyitems  # noqa: E402, F401\n",
        encoding="utf-8")
    (root / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    product: p\n    pipeline: p\n    documents: d\n",
        encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
         "--strict-markers", "-m", "pipeline", "--rootdir", str(root), "-c",
         str(root / "pytest.ini"), str(root / "tests")],
        capture_output=True, text=True, check=False, cwd=root)
    assert done.returncode == 0, done.stdout + done.stderr
    collected = [line for line in done.stdout.splitlines() if "::" in line]
    assert collected == ["tests/test_b.py::test_test_b"]


def test_the_real_conftest_marks_from_the_suites_file():
    text = (REPO / "tests" / "conftest.py").read_text(encoding="utf-8")
    assert "from suite_marks import pytest_collection_modifyitems" in text


def test_pyproject_declares_the_three_suites():
    import tomllib

    declared = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    markers = declared["tool"]["pytest"]["ini_options"]["markers"]
    names = {marker.split(":")[0] for marker in markers}
    assert {"product", "pipeline", "documents"} <= names


def test_every_test_file_here_is_in_exactly_one_suite():
    done = _check(REPO)
    assert done.returncode == 0, done.stdout


def test_the_gate_runs_the_test_check():
    gate = (REPO / "scripts" / "verify.sh").read_text(encoding="utf-8")
    steps = [line for line in gate.splitlines() if line.startswith("want ")]
    assert any("scripts/check_tests.py" in line for line in steps)
    # One step still runs every suite: no marker but the container's and the clock's.
    assert any('pytest -q -m "not e2e and not timing"' in line for line in steps)
