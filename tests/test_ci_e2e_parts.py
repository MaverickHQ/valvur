"""CI's end-to-end suites run as parts, side by side, under one verdict.

One job ran the three suites in order: 592 s on amd64 on 2026-12-26 (run 51952345801),
the longest thing after the image's build. Each architecture now runs them as four
parts, a runner each. The check `main`'s protection requires, `end-to-end (real
container)`, is a job of that name that is green only when every part of its
architecture ran its suites and passed: not when one failed, not when one was skipped,
not when the run was cancelled before they ended.

The workflow's own shell is run here, with a part's outcome in the environment as
GitHub would put it.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CI = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
ARCHITECTURES = ["amd64", "arm64"]


def _job(key: str) -> str:
    start = CI.index(f"\n  {key}:\n")
    following = re.search(r"\n  [a-z][\w-]*:\n", CI[start + 1:])
    return CI[start:start + 1 + following.start()] if following else CI[start:]


def _steps(job: str) -> list[str]:
    """Each step's text, from its `- ` to the end of its last line."""
    return ["- " + step.rstrip("\n") + "\n" for step in (
        "\n" + job.split("\n    steps:\n", 1)[1]).split("\n      - ")[1:]]


def _step(job: str, name: str) -> str:
    found = [step for step in _steps(job) if step.startswith(f"- name: {name}")]
    assert len(found) == 1, name
    return found[0]


def _shell(step: str) -> str:
    """A step's `run: |` block, as the runner would hand it to bash: its lines, up to
    the first that is not indented as the block is."""
    block = []
    for line in step.split("        run: |\n", 1)[1].splitlines():
        if line.strip() and not line.startswith(" " * 10):
            break
        block.append(line)
    return textwrap.dedent("\n".join(block)) + "\n"


def _run(step: str, env: dict[str, str], tmp_path: Path) -> tuple[int, str, str]:
    """Run a step's shell with `env`; returns how it ended, what it printed and what it
    wrote to `GITHUB_OUTPUT`."""
    output = tmp_path / "output"
    output.write_text("")
    ended = subprocess.run(
        ["bash", "-e", "-c", _shell(step)], capture_output=True, text=True, check=False,
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(output), **env})
    return ended.returncode, ended.stdout + ended.stderr, output.read_text()


def _parts() -> list[str]:
    line = next(line for line in _job("e2e").splitlines() if line.startswith("        part: ["))
    return [name.strip() for name in line.split("[", 1)[1].rstrip("]").split(",")]


def _required() -> set[str]:
    spec = importlib.util.spec_from_file_location("ci_verdict",
                                                  REPO / "scripts" / "ci_verdict.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return set(module.REQUIRED)


def test_each_architecture_runs_the_same_four_parts():
    job = _job("e2e")

    assert "        arch: [amd64, arm64]\n" in job
    assert _parts() == ["constraints", "e2e-1of2", "e2e-2of2", "timing"]
    # What differs by architecture is added to its legs, never a leg of its own.
    include = job.split("        include:\n", 1)[1].split("\n    runs-on:", 1)[0]
    assert re.findall(r"- arch: (\w+)", include) == ARCHITECTURES
    assert "part:" not in include
    assert "fail-fast: false" in job          # one part failing never hides another


def test_a_leg_runs_its_own_part_through_the_one_script():
    step = _step(_job("e2e"), "End-to-end, against the image just built")

    assert "        id: suites\n" in step
    assert "          VALVUR_SUITE_PART: ${{ matrix.part }}\n" in step
    assert "        run: scripts/container_suites.sh .venv/bin/python --timing\n" in step
    # One condition, and not a part's: a tree a pull request's run already passed
    # (`tests/test_ci_tested_jobs.py`).
    assert re.findall(r"(?m)^        if: (.+)$", step) == [
        "needs.proof.outputs.tested != 'true'"]


def test_a_leg_says_it_passed_as_its_last_step_and_only_if_its_suites_ran(tmp_path):
    steps = _steps(_job("e2e"))
    last = steps[-1]

    assert "        id: ran\n" in last
    assert "          SUITES: ${{ steps.suites.outcome }}\n" in last
    assert not [step for step in steps if "continue-on-error" in step]
    for arch in ARCHITECTURES:
        for part in _parts():
            code, _, wrote = _run(last, {"SUITES": "success", "ARCH": arch, "PART": part},
                                  tmp_path)
            assert code == 0
            assert wrote == f"{arch}_{part.replace('-', '_')}=passed\n"
    # A part whose suites did not run says nothing, and fails.
    for outcome in ("skipped", "failure", "cancelled", ""):
        code, _, wrote = _run(last, {"SUITES": outcome, "ARCH": "amd64", "PART": "timing"},
                              tmp_path)
        assert code != 0 and wrote == "", outcome


def test_the_job_gives_one_output_for_every_part_of_every_architecture():
    job = _job("e2e")
    block = job.split("\n    outputs:\n", 1)[1].split("\n    steps:\n", 1)[0]
    declared = dict(re.findall(r"(?m)^      (\w+): \$\{\{ steps\.ran\.outputs\.(\w+) \}\}$",
                               block))

    wanted = {f"{arch}_{part.replace('-', '_')}" for arch in ARCHITECTURES for part in _parts()}
    assert set(declared) == wanted
    assert all(name == source for name, source in declared.items())


def test_the_required_check_is_a_verdict_job_that_always_runs():
    job = _job("e2e-verdict")

    assert "    name: ${{ matrix.name }}\n" in job
    assert re.findall(r"(?m)^          - name: (.+)\n            arch: (\w+)$", job) == [
        ("end-to-end (real container)", "amd64"),
        ("end-to-end (real container, arm64)", "arm64")]
    # A job that waits on a failed or cancelled one is skipped unless it says otherwise,
    # and a skipped job reports success to a required check.
    assert "\n    if: always()\n" in job
    assert re.search(r"(?m)^    needs: (e2e|\[[\w, -]*\be2e\b[\w, -]*\])$", job)
    # No part's own name is a required check's: only the verdict stands for them.
    assert "name: end-to-end (real container, ${{ matrix.arch }}), ${{ matrix.part }}" \
        in _job("e2e")
    assert CI.count("name: end-to-end (real container)\n") == 1
    assert "end-to-end (real container)" in _required()


def _outputs() -> list[str]:
    """Every output the legs give: an architecture's part, as `amd64_e2e_1of2`."""
    return [f"{arch}_{part.replace('-', '_')}" for arch in ARCHITECTURES for part in _parts()]


def test_the_verdict_is_given_every_part_by_name_and_reads_its_own_architectures():
    """Each output by its own name, with no computed index for GitHub to resolve; the
    step's shell picks its architecture's."""
    step = _steps(_job("e2e-verdict"))[-1]

    given = re.findall(r"(?m)^          (\w+): \$\{\{ needs\.e2e\.outputs\.(\w+) \}\}$", step)
    assert given == [(name, name) for name in _outputs()]
    assert "outputs[" not in _job("e2e-verdict")
    assert "needs.e2e.result" not in _job("e2e-verdict")
    loop = re.search(r"(?m)^          for part in (.+); do$", step)[1]
    assert loop.split() == _parts()


def _verdict_env(arch: str = "amd64", **outcomes: str) -> dict[str, str]:
    """What the verdict's step is given: `arch`'s parts passed, the other's did not
    end, and `outcomes` over that."""
    env = {name: "passed" if name.startswith(arch) else "" for name in _outputs()}
    return {"ARCH": arch, **env, **outcomes}


def test_the_verdict_is_green_when_every_part_passed(tmp_path):
    step = _steps(_job("e2e-verdict"))[-1]

    for arch in ARCHITECTURES:
        code, printed, _ = _run(step, _verdict_env(arch), tmp_path)
        assert code == 0, printed
        for part in _parts():
            assert f"passed on {arch}: {part}" in printed


def test_the_verdict_is_red_when_any_part_did_not_pass_and_names_it(tmp_path):
    step = _steps(_job("e2e-verdict"))[-1]

    for part in _parts():
        # Nothing written: the part failed, was skipped or was cancelled.
        for said in ("", "skipped", "failed"):
            env = _verdict_env(**{f"amd64_{part.replace('-', '_')}": said})
            code, printed, _ = _run(step, env, tmp_path)
            assert code == 1, (part, said)
            assert f"::error::end-to-end on amd64: the part '{part}'" in printed


def test_the_verdict_is_red_when_the_run_was_cancelled_before_any_part_ended(tmp_path):
    step = _steps(_job("e2e-verdict"))[-1]

    code, printed, _ = _run(step, {"ARCH": "arm64", **dict.fromkeys(_outputs(), "")}, tmp_path)
    assert code == 1
    assert printed.count("::error::end-to-end on arm64") == len(_parts())


def test_one_architectures_parts_do_not_stand_for_the_others(tmp_path):
    """`end-to-end (real container)` is amd64's: arm64's parts neither pass it nor fail it."""
    step = _steps(_job("e2e-verdict"))[-1]
    arm_passed = {"ARCH": "amd64", **{name: "passed" if name.startswith("arm64") else ""
                                      for name in _outputs()}}

    code, printed, _ = _run(step, arm_passed, tmp_path)
    assert code == 1
    assert printed.count("::error::end-to-end on amd64") == len(_parts())
    code, _, _ = _run(step, _verdict_env("amd64", arm64_timing="failed"), tmp_path)
    assert code == 0


def test_what_is_an_architectures_runs_once_in_one_part():
    """The runtimes' parity guard, Opengrep's signatures and the licence check are not a
    suite's: each runs in one leg of its architecture, the shortest."""
    job = _job("e2e")
    once = [step for step in _steps(job) if "matrix.part == " in step]

    assert [re.search(r"matrix\.part == '([\w-]+)'", step)[1] for step in once] \
        == ["timing"] * 5
    assert "timing" in _parts()
    headers = [step.splitlines()[0] for step in once]
    assert headers[0] == "- name: Restore the package-name index between runs"
    assert headers[1] == "- name: Runtime parity actually ran on both runtimes"
    assert headers[2].startswith("- uses: sigstore/cosign-installer@")
    assert headers[3] == "- name: The Opengrep binaries are signed by Opengrep (15.2)"
    assert headers[4] == "- name: valvur adds no GPL component (F10.4)"
    # Podman is every x86 leg's: the tests over both runtimes are in the shared-out run.
    podman = _step(job, "Make the image visible to podman")
    assert "        if: matrix.podman && needs.proof.outputs.tested != 'true'\n" in podman


def test_one_leg_of_an_architecture_saves_the_name_index_and_the_others_only_restore_it():
    """As before the suites ran as parts, a run saves the index once an architecture:
    43 MB an entry, in a cache that stood at 10.8 GB of its 10 on 2026-12-26."""
    job = _job("e2e")
    saves = _step(job, "Restore the package-name index between runs")
    restores = _step(job, "Restore it, in the parts that do not save it")
    key = ("          key: valvur-name-index-${{ github.job }}-${{ matrix.runner }}"
           "-${{ github.run_id }}\n")

    assert re.search(r"(?m)^        uses: actions/cache@[0-9a-f]{40} ", saves)
    assert "        if: matrix.part == 'timing' && " in saves
    pin = re.search(r"actions/cache@([0-9a-f]{40})", saves)[1]
    assert f"        uses: actions/cache/restore@{pin} " in restores
    assert "        if: matrix.part != 'timing' && " in restores
    for step in (saves, restores):
        assert key in step
        assert "          path: ~/.cache/valvur/names\n" in step
        assert "          restore-keys: valvur-name-index-\n" in step
    assert job.count("uses: actions/cache") == 2
