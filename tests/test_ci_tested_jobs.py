"""On `main`, a job does nothing only on proof that its tree was tested, and still reports.

`tests/test_ci_tested_tree.py` holds what the proof is. This file holds the workflow
to it: one job asks, and only on a push; the jobs that wait on it skip their work on
its word and on nothing else; they run, so each required check is reported under its
own name by a job that ended, never by one that was skipped; the jobs whose result is
not the tree's alone do not wait on it; and the record a pull request's run leaves is
written after every job passed, by a job that cannot run past a failure.

The workflow's own shell is run here where it decides something.
"""

from __future__ import annotations

import re

from test_ci_e2e_parts import CI, _job, _outputs, _required, _run, _step, _steps

#: The one condition under which a step's work is not done.
UNTESTED = "needs.proof.outputs.tested != 'true'"
NOTICE = """- name: This tree passed every check in a pull request's run
        if: needs.proof.outputs.tested == 'true'
        env:
          RUN: ${{ needs.proof.outputs.run }}
        run: echo "this tree passed every check in run $RUN, and is not tested again here"
"""
#: What a tree settles: these skip their work on the proof.
WAITING = ["guard", "floor", "test", "e2e", "published", "imagegate"]
#: What a tree does not settle, or what holds the image to it: these run whole.
WHOLE = ["image", "rebuild", "reproducible", "selfscan"]


def _keys() -> list[str]:
    return re.findall(r"(?m)^  ([a-z][\w-]*):$", CI.split("\njobs:\n", 1)[1])


def _needs(job: str) -> list[str]:
    inline = re.search(r"(?m)^    needs: (.+)$", job)
    if inline:
        return [name.strip() for name in inline[1].strip("[]").split(",")]
    listed = re.search(r"(?m)^    needs:\n((?:      - [\w-]+\n)+)", job)
    return re.findall(r"- ([\w-]+)", listed[1]) if listed else []


def _condition(job: str) -> str | None:
    found = re.search(r"(?m)^    if: (.+)$", job)
    return found[1] if found else None


def test_every_job_is_one_this_file_knows():
    assert sorted(_keys()) == sorted(
        [*WAITING, *WHOLE, "proof", "e2e-verdict", "mutation", "tested"])


def test_one_job_asks_whether_the_tree_was_tested_and_only_on_a_push():
    job = _job("proof")
    steps = _steps(job)

    assert not _needs(job) and _condition(job) is None
    assert len(steps) == 2
    for step in steps:
        assert "        if: github.event_name == 'push'\n" in step
        assert "continue-on-error" not in step
    assert steps[0].startswith("- uses: actions/checkout@")
    assert "ref:" not in steps[0]                       # the commit the push is of
    assert "        run: python3 scripts/ci_reuse.py tested\n" in steps[1]
    assert "          GITHUB_TOKEN: ${{ github.token }}\n" in steps[1]
    declared = job.split("\n    outputs:\n", 1)[1].split("\n    steps:\n", 1)[0]
    assert declared == ("      tested: ${{ steps.tested.outputs.tested }}\n"
                        "      run: ${{ steps.tested.outputs.run }}")


def test_only_the_jobs_that_read_other_runs_may():
    """`actions: read`, to `proof` and to `image`, and nothing else is new."""
    granted = {key: re.findall(r"(?m)^      ([\w-]+): (\w+)", _job(key).split(
        "\n    permissions:\n", 1)[1].split("\n    steps:", 1)[0].split("\n    outputs:", 1)[0])
        for key in _keys() if "\n    permissions:\n" in _job(key)}

    assert granted == {
        "proof": [("contents", "read"), ("actions", "read")],
        "image": [("contents", "read"), ("actions", "read")],
        "selfscan": [("contents", "read"), ("security-events", "write")],
    }
    assert re.search(r"(?m)^permissions:\n((?:  .+\n)+)", CI)[1] == "  contents: read\n"
    assert "pull_request_target" not in CI and "secrets." not in CI


def test_the_jobs_a_tree_settles_wait_for_the_answer_and_run_whatever_it_is():
    """`!cancelled()`: a job that waits on one that failed is skipped otherwise, and a
    skipped job reports success. If `proof` fails, these run, and run whole."""
    for key in WAITING:
        job = _job(key)
        assert "proof" in _needs(job), key
        assert _condition(job) == "${{ !cancelled() }}", key


def test_their_work_is_skipped_on_the_proof_and_on_nothing_else():
    for key in WAITING:
        steps = _steps(_job(key))
        assert steps[0] == NOTICE, key
        for step in steps[1:]:
            conditions = re.findall(r"(?m)^        if: (.+)$", step)
            if step.startswith("- uses: actions/checkout@"):
                assert conditions == [], key
                continue
            assert len(conditions) == 1, (key, step.splitlines()[0])
            assert conditions[0] == UNTESTED or conditions[0].endswith(f" && {UNTESTED}"), \
                (key, step.splitlines()[0])
            assert "||" not in conditions[0], (key, step.splitlines()[0])


def test_the_proof_is_read_in_those_forms_and_no_other():
    """Every place the answer is read: a step's condition, the line a job prints, and
    the end-to-end verdict's environment."""
    read = [line.strip() for line in CI.splitlines()
            if "needs.proof" in line and not line.lstrip().startswith("#")]
    other = [line for line in read
             if not (line.startswith("if: ") and line.endswith(UNTESTED))
             and line not in ("if: needs.proof.outputs.tested == 'true'",
                              "RUN: ${{ needs.proof.outputs.run }}",
                              "TESTED: ${{ needs.proof.outputs.tested }}")]

    assert other == []
    assert CI.count("if: needs.proof.outputs.tested == 'true'\n") == len(WAITING)


def test_what_a_tree_does_not_settle_runs_whole_in_every_run():
    """The self-scan reads the day's vulnerability data and writes `main`'s record in
    code scanning. It uses the image, and an image in use is built again and compared."""
    for key in WHOLE:
        job = _job(key).split("\n  # ", 1)[0]       # not the next job's comment
        assert "proof" not in job, key
    assert _needs(_job("selfscan")) == ["image"]
    assert _needs(_job("reproducible")) == ["image", "rebuild"]
    assert not _needs(_job("image")) and not _needs(_job("rebuild"))


def test_no_job_that_stands_for_a_check_can_be_skipped():
    """A skipped job counts as passed where a check is required, and as unreadable to
    the release. Only the two jobs that are a pull request's alone have a condition of
    their own."""
    conditions = {key: _condition(_job(key)) for key in _keys()}

    assert {key: found for key, found in conditions.items()
            if found not in (None, "${{ !cancelled() }}", "always()")} == {
        "mutation": "github.event_name == 'pull_request'",
        "tested": "github.event_name == 'pull_request' && github.run_attempt == '1'"}
    # And every required check is still a job's name.
    names = set()
    for key in _keys():
        job = _job(key)
        name = re.search(r"(?m)^    name: (.+)$", job)[1]
        if name == "${{ matrix.name }}":
            names |= set(re.findall(r"(?m)^          - name: (.+)$", job))
        elif "${{ matrix.python }}" in name:
            versions = re.search(r'(?m)^        python: \[(.+)\]$', job)[1]
            names |= {name.replace("${{ matrix.python }}", v.strip().strip('"'))
                      for v in versions.split(",")}
        elif "${{ matrix.arch }}" in name:
            names |= {name.replace("${{ matrix.arch }}", arch) for arch in ("amd64", "arm64")}
        else:
            names.add(name)
    assert _required() <= names, _required() - names


def test_the_end_to_end_verdict_passes_on_the_proof_or_on_every_part(tmp_path):
    job = _job("e2e-verdict")
    step = _steps(job)[-1]
    nothing_ran = {"ARCH": "amd64", **dict.fromkeys(_outputs(), "")}

    assert _needs(job) == ["proof", "e2e"] and _condition(job) == "always()"
    assert "          TESTED: ${{ needs.proof.outputs.tested }}\n" in step
    code, printed, _ = _run(step, {**nothing_ran, "TESTED": "true", "RUN": "41"}, tmp_path)
    assert code == 0
    assert "this tree passed every check in run 41" in printed
    # Anything but the proof's own word, and the parts are what counts.
    for said in ("", "false", "True", "1", "yes"):
        code, printed, _ = _run(step, {**nothing_ran, "TESTED": said, "RUN": "41"}, tmp_path)
        assert code == 1, said
        assert printed.count("::error::end-to-end on amd64") == 4


def test_the_record_is_written_by_a_job_that_waits_on_every_other():
    job = _job("tested")

    assert sorted(_needs(job)) == sorted(set(_keys()) - {"tested", "mutation"})
    # No status function: the job runs only if every job it waits on succeeded. And
    # only in a run's first attempt: a re-run keeps the results of the jobs it does
    # not repeat, and `scripts/ci_reuse.py tested` takes no record from one.
    assert _condition(job) == "github.event_name == 'pull_request' && github.run_attempt == '1'"
    for word in ("always()", "cancelled()", "failure()", "continue-on-error", "overwrite"):
        assert word not in job, word


def test_the_record_is_the_tree_the_script_names_once_it_has_read_every_result():
    job = _job("tested")
    steps = _steps(job)
    record = _step(job, "Every job passed, on this tree")

    assert [step.splitlines()[0].split("@")[0] for step in steps] == [
        "- uses: actions/checkout", "- name: Every job passed, on this tree",
        "- uses: actions/upload-artifact"]
    assert "          NEEDS: ${{ toJSON(needs) }}\n" in record
    assert "          python3 scripts/ci_reuse.py record\n" in record
    assert "          name: tested-${{ steps.record.outputs.tree }}\n" in steps[2]
    assert "          if-no-files-found: error\n" in steps[2]
    assert not re.search(r"(?m)^        if:", "".join(steps))
    assert "ref:" not in steps[0]                       # the tree this run tested


def test_no_step_is_let_to_fail_but_the_two_that_fall_back_to_a_build():
    assert len(re.findall(r"(?m)^        continue-on-error:", CI)) == 2
    assert _job("image").count("\n        continue-on-error: true") == 2
    # One job may fail and not fail the run: it reports, is a pull request's alone,
    # and the record does not wait on it.
    assert [key for key in _keys() if "\n    continue-on-error:" in _job(key)] == ["mutation"]
    assert CI.count("continue-on-error") == 3


def test_no_step_of_these_jobs_puts_an_expression_in_a_scripts_text():
    for key in ("proof", "tested"):
        for step in _steps(_job(key)):
            if "        run: " in step:
                assert "${{" not in step.split("        run: ", 1)[1], (key, step)
