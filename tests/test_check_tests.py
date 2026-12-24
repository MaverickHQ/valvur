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


# ------------------------------------------- the four calls a test may not make (R4.5)

def _one_file(tmp_path: Path, body: str, allowed: str = "") -> subprocess.CompletedProcess[str]:
    """The check, on a tree whose one test file holds `body`."""
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "suites.toml").write_text(
        'product = ["test_a.py"]\npipeline = []\ndocuments = []\n' + allowed, encoding="utf-8")
    (tests / "test_a.py").write_text(body, encoding="utf-8")
    return _check(tmp_path)


def test_reading_the_whole_temporary_folder_is_refused(tmp_path):
    done = _one_file(tmp_path, "import tempfile\n\nHERE = tempfile.gettempdir()\n")
    assert done.returncode == 1
    assert "tests/test_a.py:3: reads the machine's temporary folder (gettempdir)" in done.stdout


def test_listing_every_container_or_volume_is_refused(tmp_path):
    done = _one_file(tmp_path, '''import subprocess

def test_x(name):
    subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"])
    subprocess.run(["docker", "ps", "-a", "--filter", "name=valvur-"])
    subprocess.run(["docker", "volume", "ls", "-q", "--filter", "name=-snapshot"])
    subprocess.run(["docker", "volume", "ls", "-q"])
    subprocess.run(["docker", "ps", "--filter", f"name=valvur-"])
    subprocess.run([runtime, "ps", "-a", "--filter", f"name=^{name}$"])
    subprocess.run([runtime, "volume", "ls", "-q", "--filter", f"name=^{name}-snapshot$"])
''')
    assert done.returncode == 1
    said = done.stdout.splitlines()
    assert "tests/test_a.py:4: lists every container on the machine (ps)" in said[0]
    assert "tests/test_a.py:5: lists containers by a name every Scan Run shares (ps)" in said[1]
    assert ("tests/test_a.py:6: lists volumes by a name every Scan Run shares (volume ls)"
            in said[2])
    assert "tests/test_a.py:7: lists every volume on the machine (volume ls)" in said[3]
    assert "tests/test_a.py:8: lists containers by a name every Scan Run shares (ps)" in said[4]
    assert len(said) == 5                # a filter that holds a name the test made passes


def test_walking_a_folder_of_the_repository_is_refused(tmp_path):
    done = _one_file(tmp_path, '''from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"


def _pages(root):
    return sorted(root.rglob("*.md"))


def test_x(tmp_path):
    here = REPO / "tests"
    assert list(DOCS.glob("*.md"))
    assert list(here.iterdir())
    assert _pages(REPO)
    assert list(Path("docs").glob("*.md"))
    assert list(tmp_path.glob("*"))
    assert list((tmp_path / "out").rglob("*"))
''')
    assert done.returncode == 1
    said = done.stdout.splitlines()
    assert "tests/test_a.py:8: walks a folder of the repository (rglob)" in said[0]
    assert "tests/test_a.py:13: walks a folder of the repository (glob)" in said[1]
    assert "tests/test_a.py:14: walks a folder of the repository (iterdir)" in said[2]
    assert "tests/test_a.py:16: walks a folder of the repository (glob)" in said[3]
    assert len(said) == 4                # what the test made in its own folder passes


def test_starting_a_bare_valvur_is_refused(tmp_path):
    done = _one_file(tmp_path, '''import subprocess

def test_x(image):
    subprocess.run(["valvur", "scan", "."])
    subprocess.run("valvur update", shell=True)
    subprocess.run(["docker", "run", image, "valvur", "scan", "/src"])
    names = ["valvur"]
''')
    assert done.returncode == 1
    said = done.stdout.splitlines()
    assert "tests/test_a.py:4: starts `valvur` by its bare name (valvur)" in said[0]
    assert "tests/test_a.py:5: starts `valvur` by its bare name (valvur)" in said[1]
    assert len(said) == 2                # inside a container, or as a word, it is not a start


WALK = ("from pathlib import Path\n\nREPO = Path(__file__).parent.parent\n"
        "ALL = list(REPO.glob('*'))\n")


def test_a_call_on_the_list_with_its_reason_passes(tmp_path):
    allowed = ('\n[[allowed]]\nfile = "test_a.py"\ncall = "glob"\n'
               'reason = "the package ships every file in this folder, tracked or not"\n')
    done = _one_file(tmp_path, WALK, allowed)
    assert done.returncode == 0, done.stdout


def test_an_exception_needs_its_reason(tmp_path):
    done = _one_file(tmp_path, WALK, '\n[[allowed]]\nfile = "test_a.py"\ncall = "glob"\n')
    assert done.returncode == 1
    assert "tests/suites.toml: the exception for glob in test_a.py gives no reason" in done.stdout


def test_an_exception_nothing_uses_is_named(tmp_path):
    allowed = ('\n[[allowed]]\nfile = "test_a.py"\ncall = "rglob"\n'
               'reason = "kept from before the file was changed, and now for nothing"\n')
    done = _one_file(tmp_path, "X = 1\n", allowed)
    assert done.returncode == 1
    assert ("tests/suites.toml: the exception for rglob in test_a.py is used by nothing"
            in done.stdout)
