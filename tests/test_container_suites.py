"""`scripts/container_suites.sh`: the container suites, started one way (04,
Requirement 6; D83l).

CI and the release each spelt their own `pytest` lines. CI ran the suites through
`uv run`, with the interpreter's folder on the `PATH`; the release ran eleven constraint
tests twice. Both now call this script, and differ in the interpreter, the image and
whether the timing tests run.

The interpreter is the boundary. A script that records its arguments stands in for it,
so these tests hold what is started and in what order, never what the suites find.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from tracked import files

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "container_suites.sh"

#: Stands in for the interpreter: one line of arguments a run, and the `PATH` it saw.
RECORDER = """#!/bin/sh
printf '%s\\t' "$@" >> "$RECORD"
printf '\\n' >> "$RECORD"
printf '%s\\n' "$PATH" >> "$RECORD.path"
[ -f "$RECORD.fail" ] && [ "$(wc -l < "$RECORD" | tr -d ' ')" = "$(cat "$RECORD.fail")" ] && exit 1
exit 0
"""


@pytest.fixture
def suites(tmp_path):
    """Run the script with the recorder as its interpreter; returns each run's
    arguments, the `PATH` each saw, and how the script ended."""
    interpreter = tmp_path / "venv" / "bin" / "python"
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text(RECORDER)
    interpreter.chmod(0o755)
    record = tmp_path / "record"

    def run(*arguments: str, fail_at: int | None = None, given: tuple[str, ...] | None = None):
        for old in (record, Path(f"{record}.path"), Path(f"{record}.fail")):
            old.unlink(missing_ok=True)
        if fail_at is not None:
            Path(f"{record}.fail").write_text(str(fail_at))
        env = {**os.environ, "RECORD": str(record), "VALVUR_IMAGE": "valvur:under-test"}
        ended = subprocess.run(
            [str(SCRIPT), *(given if given is not None else (str(interpreter), *arguments))],
            cwd=tmp_path, env=env, capture_output=True, text=True, check=False)
        runs = [line.rstrip("\t").split("\t") for line in record.read_text().splitlines()
                ] if record.is_file() else []
        paths = Path(f"{record}.path").read_text().splitlines() if runs else []
        return runs, paths, ended

    run.interpreter = interpreter
    return run


def _collected(arguments: list[str]) -> set[str]:
    """The tests pytest itself selects for one run's arguments, less `-m pytest -q -rP`."""
    listed = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
         *arguments[4:]],
        cwd=REPO, capture_output=True, text=True, check=False).stdout
    return {line for line in listed.splitlines() if "::" in line}


def test_the_script_runs_the_constraints_then_the_rest_once_each(suites):
    runs, _, ended = suites()
    assert ended.returncode == 0, ended.stderr
    assert len(runs) == 2

    constraints, rest = runs
    # First the constraint files and `test_not_cuttable.py`, whole.
    named = [argument for argument in constraints if argument.endswith(".py")]
    assert named == [f"tests/{path.name}" for path in files(
        REPO, "tests", "test_constraints_*.py")] + ["tests/test_not_cuttable.py"]
    assert len(named) == 8
    # Then every other test that needs a container: no file is named, by any spelling
    # pytest would run, and the constraint files are left out.
    assert rest[rest.index("-m", 1) + 1] == "e2e"
    assert not [argument for argument in rest if argument.endswith(".py")
                and not argument.startswith("--ignore")]

    # Held against what pytest selects: nothing runs twice, and nothing marked e2e is
    # left out of both.
    first, second = _collected(constraints), _collected(rest)
    assert first and second and not first & second
    assert not [test for test in second
                if re.match(r"tests/(test_constraints_\w+|test_not_cuttable)\.py::", test)]
    assert _collected(["-m", "pytest", "-q", "-rP", "-m", "e2e"]) <= first | second

    # With the timing tests, three runs at most.
    assert len(suites("--timing")[0]) == 3


def test_every_run_keeps_the_report_of_passed_output(suites):
    runs, _, _ = suites("--timing")

    # `-rP` shows what a passing test printed: the memory measurement must stay in the log.
    assert [run[:4] for run in runs] == [["-m", "pytest", "-q", "-rP"]] * 3


def test_timing_runs_only_when_asked(suites):
    def marks(runs):
        return [run[index + 1] for run in runs for index, argument in enumerate(run)
                if argument == "-m" and index > 0]

    assert marks(suites()[0]) == ["e2e"]
    assert marks(suites("--timing")[0]) == ["e2e", "timing"]
    # The script says why the release does not ask.
    assert re.search(r"(?m)^#.*release does not run the timing tests", SCRIPT.read_text())


def test_the_interpreters_folder_is_never_put_on_the_path(suites):
    runs, paths, _ = suites("--timing")

    assert len(paths) == len(runs) == 3
    assert set(paths) == {os.environ["PATH"]}
    assert str(suites.interpreter.parent) not in paths[0].split(os.pathsep)


def test_a_run_that_fails_ends_the_script_and_is_named(suites):
    runs, _, ended = suites("--timing", fail_at=1)

    assert ended.returncode == 1
    assert len(runs) == 1                           # nothing is started after a failure
    assert "container suites: the constraint tests failed" in ended.stderr


def test_what_is_not_an_interpreter_or_the_one_flag_is_refused(suites):
    for given in ((), ("no/such/python",), (str(suites.interpreter), "--fast")):
        runs, _, ended = suites(given=given)
        assert ended.returncode == 2 and not runs
        assert "usage: scripts/container_suites.sh <python> [--timing]" in ended.stderr


def _runs(workflow: str, job: str) -> list[str]:
    """Every line a job runs, `run:` lines and the lines of its `run: |` blocks alike."""
    text = (REPO / ".github" / "workflows" / workflow).read_text()
    body = text.split(f"\n  {job}:\n", 1)[1]
    body = re.split(r"\n  [a-z][a-z-]*:\n", body, maxsplit=1)[0]
    return [line.strip().removeprefix("run: ") for line in body.splitlines()
            if not line.lstrip().startswith("#")]


def test_ci_starts_the_container_suites_through_the_script():
    lines = _runs("ci.yml", "e2e")

    assert "scripts/container_suites.sh .venv/bin/python --timing" in lines
    # No `pytest` line of its own for those suites: the one left is the runtimes'
    # parity guard, which names its file.
    own = [line for line in lines if "pytest" in line]
    assert own == ['uv run pytest -q tests/test_runtimes.py -k "docker or podman" -rs '
                   "| tee parity.txt"]


def test_the_release_starts_the_container_suites_through_the_script():
    lines = _runs("release.yml", "artifact")

    assert 'scripts/container_suites.sh "$VENV/bin/python"' in lines
    assert not [line for line in lines if "-m pytest" in line or "--timing" in line]
    # Nothing but the interpreter and the image differs from CI's call, and the
    # timing tests, which the release does not ask for.
    release = (REPO / ".github" / "workflows" / "release.yml").read_text()
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text()
    step = release[:release.index('run: scripts/container_suites.sh "$VENV/bin/python"')]
    assert step.rstrip().endswith("VALVUR_IMAGE: ${{ env.IMAGE }}@${{ env.DIGEST }}")
    step = ci[:ci.index("run: scripts/container_suites.sh .venv/bin/python --timing")]
    assert "VALVUR_IMAGE: valvur:dev" in step[-900:]
    # The `verify` job's own line stays: the whole suite, when CI's verdict is unreadable.
    assert "run: uv run pytest -q" in _runs("release.yml", "verify") or \
        "uv run pytest -q" in _runs("release.yml", "verify")


def test_a_passed_tests_folder_is_not_kept_and_a_failed_ones_is(tmp_path):
    """The script starts three sessions, and pytest keeps every test's folder from its
    last three: 7.5 GB under the temporary folder after one call, measured on Linux on
    2026-12-25, where the next call found no room. The project's settings keep a
    failed test's folder, which is the one somebody reads, and no other."""
    tests = tmp_path / "t"
    tests.mkdir()
    (tests / "test_two.py").write_text(
        "def test_passes(tmp_path):\n    (tmp_path / 'made').write_text('x')\n\n"
        "def test_fails(tmp_path):\n    (tmp_path / 'made').write_text('x')\n    assert 0\n",
        encoding="utf-8")
    base = tmp_path / "base"

    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "-c", str(REPO / "pyproject.toml"), "--rootdir", str(tests),
         f"--basetemp={base}", str(tests / "test_two.py")],
        cwd=tests, capture_output=True, text=True, check=False)

    kept = sorted(path.name for path in base.iterdir()
                  if path.is_dir() and not path.is_symlink())
    assert kept == ["test_fails0"]
