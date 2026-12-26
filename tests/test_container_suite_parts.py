"""`scripts/container_suites.sh` runs one part of the suites when asked, and the parts
are the whole.

CI ran the three suites one after another in one job: 82 s, 398 s and 14 s on amd64 on
2026-12-26 (run 51952345801), 495 s of a 592 s job. `VALVUR_SUITE_PART` names one part,
so CI gives each its own runner and waits for the slowest instead of the sum. The middle
run, the tests marked e2e, is the long one and is shared out by test file.

What must hold, and what these tests hold against pytest's own collection: every test
the whole script runs is run by exactly one part. With no part named the script runs as
it did, which is what the release and the lane call.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from test_container_suites import RECORDER, SCRIPT, _collected

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"


@pytest.fixture
def part(tmp_path):
    """Run the script for one part, a recorder standing in for the interpreter; returns
    each run's arguments and how the script ended."""
    interpreter = tmp_path / "venv" / "bin" / "python"
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text(RECORDER)
    interpreter.chmod(0o755)
    record = tmp_path / "record"

    def run(name: str | None, *arguments: str):
        record.unlink(missing_ok=True)
        env = {**os.environ, "RECORD": str(record), "VALVUR_IMAGE": "valvur:under-test"}
        env.pop("VALVUR_SUITE_PART", None)
        if name is not None:
            env["VALVUR_SUITE_PART"] = name
        ended = subprocess.run([str(SCRIPT), str(interpreter), *arguments],
                               cwd=tmp_path, env=env, capture_output=True, text=True,
                               check=False)
        runs = [line.rstrip("\t").split("\t") for line in record.read_text().splitlines()
                ] if record.is_file() else []
        return runs, ended

    return run


def _ci_parts() -> list[str]:
    """The parts CI's end-to-end job runs, from its matrix."""
    job = WORKFLOW.read_text(encoding="utf-8").split("\n  e2e:\n", 1)[1]
    line = next(line for line in job.splitlines() if line.strip().startswith("part: ["))
    return [name.strip() for name in line.split("[", 1)[1].rstrip("]").split(",")]


def test_with_no_part_named_the_script_runs_every_suite_as_it_did(part):
    runs, ended = part(None, "--timing")

    assert ended.returncode == 0, ended.stderr
    assert len(runs) == 3


def test_each_part_is_one_run(part):
    for name in ("constraints", "e2e-1of2", "e2e-2of2", "timing"):
        runs, ended = part(name, "--timing")
        assert ended.returncode == 0, (name, ended.stderr)
        assert len(runs) == 1, name
        assert runs[0][:4] == ["-m", "pytest", "-q", "-rP"], name


def test_the_constraints_part_and_the_timing_part_are_the_whole_scripts_runs(part):
    whole, _ = part(None, "--timing")

    assert part("constraints", "--timing")[0] == [whole[0]]
    assert part("timing", "--timing")[0] == [whole[2]]


def test_the_shares_of_the_e2e_run_hold_every_test_file_once(part):
    one, two = part("e2e-1of2")[0][0], part("e2e-2of2")[0][0]

    for run in (one, two):
        assert run[run.index("-m", 1) + 1] == "e2e"
    named = [[argument for argument in run if argument.endswith(".py")] for run in (one, two)]
    assert not set(named[0]) & set(named[1])
    # The disk, as the script reads it: an untracked test file is a test, and is run.
    every = [f"tests/{path.name}" for path in (REPO / "tests").glob("test_*.py")
             if not path.name.startswith("test_constraints_")
             and path.name != "test_not_cuttable.py"]
    assert sorted(named[0] + named[1]) == sorted(every)
    # Shared out one by one down the sorted list, so neither holds one end of it.
    assert abs(len(named[0]) - len(named[1])) <= 1
    # Three shares are the whole too, whatever number CI uses.
    three = [part(f"e2e-{index}of3")[0][0] for index in (1, 2, 3)]
    assert sorted(argument for run in three for argument in run
                  if argument.endswith(".py")) == sorted(every)


def test_the_shares_run_every_e2e_test_once_by_pytests_own_selection(part):
    whole = _collected(part(None)[0][1])
    one, two = (_collected(part(name)[0][0]) for name in ("e2e-1of2", "e2e-2of2"))

    assert one and two and not one & two
    assert one | two == whole, sorted(whole ^ (one | two))[:10]


def test_the_parts_ci_runs_are_the_whole_and_no_test_is_in_two(part):
    """Against what pytest selects, for the parts `ci.yml` names: the union is every
    test the whole script runs, and no test is in two parts."""
    whole = set()
    for run in part(None, "--timing")[0]:
        selected = _collected(run)
        assert selected and not whole & selected
        whole |= selected

    names = _ci_parts()
    assert len(names) == len(set(names)) >= 3
    seen: set[str] = set()
    for name in names:
        runs, ended = part(name, "--timing")
        assert ended.returncode == 0 and len(runs) == 1, (name, ended.stderr)
        selected = _collected(runs[0])
        assert selected, f"{name} runs no test"
        assert not seen & selected, f"{name} runs a test another part runs"
        seen |= selected

    assert seen == whole, sorted(whole ^ seen)[:10]


def test_a_part_that_is_not_one_is_refused_before_anything_runs(part):
    for name in ("e2e", "e2e-3of2", "e2e-0of2", "e2e-1of0", "everything", "Constraints"):
        runs, ended = part(name, "--timing")
        assert ended.returncode == 2 and not runs, name
        assert f"no part named '{name}'" in ended.stderr
        assert "constraints, e2e-<k>of<n>, timing" in ended.stderr


def test_the_timing_part_is_refused_where_the_timing_tests_are_not_asked_for(part):
    """The release does not run the timing tests: a part that would run nothing must not
    pass for having run."""
    runs, ended = part("timing")

    assert ended.returncode == 2 and not runs
    assert "--timing" in ended.stderr
