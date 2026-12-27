"""The image is reused when what it is built from has not changed, and still proven.

Every run built the image from nothing before any job could use it: 641 s on amd64 on
2026-12-26 (run 51952345801), for a change that touched nothing in the image as often
as not. The `image` job now loads the image a run on `main` built for the same key
(`tests/test_ci_image_key.py`, `tests/test_ci_image_seed.py`), holds it to this tree,
and builds only when there is none or it does not hold.

What was a check stays one. *Two builds of one tree are one image* compared the run's
image with a second build made after it. The second build, `rebuild`, is still made
from nothing in every run, now beside the first and not after it, and `reproducible`
compares it with the image the run used. For a reused image that is a comparison with
what this tree builds today, which the check never made before.

The workflow's own shell is run here, with stand-ins for `docker` and the tree check.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from test_ci_e2e_parts import CI, _job, _run, _step, _steps

REPO = Path(__file__).resolve().parent.parent
KEYED = "image-${{ matrix.arch }}-${{ steps.key.outputs.key }}"
BUILT_HERE = "steps.reuse.outputs.reused != 'true'"


def _named(job: str, start: str) -> str:
    """The one step of `job` whose first line starts with `start`."""
    found = [step for step in _steps(job) if step.startswith(start)]
    assert len(found) == 1, start
    return found[0]


def test_the_image_job_alone_may_read_other_runs():
    """`actions: read` finds the run on `main` and downloads from it. Granted to the one
    job that does, and no write anywhere new."""
    job = _job("image")
    block = job.split("\n    permissions:\n", 1)[1].split("\n    outputs:", 1)[0]

    assert re.findall(r"(?m)^      ([\w-]+): (\w+)", block) == [("contents", "read"),
                                                                 ("actions", "read")]
    top = re.search(r"(?m)^permissions:\n((?:  .+\n)+)", CI)[1]
    assert top == "  contents: read\n"
    for key in ("rebuild", "reproducible", "e2e", "e2e-verdict", "imagegate"):
        assert "actions: read" not in _job(key), key


def test_the_key_is_read_from_the_whole_history_before_anything_is_fetched():
    job = _job("image")
    names = [step.splitlines()[0] for step in _steps(job)]

    assert names[0].startswith("- uses: actions/checkout@")
    assert "          fetch-depth: 0\n" in _steps(job)[0]
    key = _step(job, "What this image is built from, as one key")
    assert '        run: python3 scripts/ci_reuse.py key "$ARCH" "$VER"\n' in key
    assert "          VER: ${{ steps.version.outputs.version }}\n" in key
    order = [names.index("- name: What this image is built from, as one key"),
             names.index("- name: A run on main that already built this key's image"),
             names.index("- name: Download that image"),
             names.index("- name: Load it, and hold it to this tree"),
             names.index("- name: Build (the version label drives the F1.9 compatibility check)")]
    assert order == sorted(order)


def test_the_image_is_downloaded_only_from_the_run_the_lookup_named():
    job = _job("image")
    seed = _step(job, "A run on main that already built this key's image")
    download = _step(job, "Download that image")

    assert '        run: python3 scripts/ci_reuse.py seed "$ARCH" "$KEY"\n' in seed
    assert "          KEY: ${{ steps.key.outputs.key }}\n" in seed
    assert "        if: steps.seed.outputs.run != ''\n" in download
    assert "          run-id: ${{ steps.seed.outputs.run }}\n" in download
    assert f"          name: {KEYED}\n" in download
    # No pattern, no other repository: the one artifact of the one run.
    assert "pattern:" not in download and "repository:" not in download


def test_a_lookup_or_a_download_that_fails_leaves_the_build_to_run():
    job = _job("image")

    for name in ("Download that image", "Load it, and hold it to this tree"):
        assert "        continue-on-error: true" in _step(job, name), name
    assert "        if: steps.download.outcome == 'success'\n" in _step(
        job, "Load it, and hold it to this tree")
    # The build, its builder and the save run unless an image was loaded and held.
    for start in ("- uses: docker/setup-buildx-action@",
                  "- name: Build (the version label drives the F1.9 compatibility check)",
                  "- name: Save it for the jobs that use it"):
        assert f"        if: {BUILT_HERE}\n" in _named(job, start), start


def _stand_ins(tmp_path: Path, *, tree: bool, label: str) -> dict[str, str]:
    """`gunzip`, `docker` and `python3`, as programs that answer what a test says."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    programs = {
        "gunzip": "#!/bin/sh\nexit 0\n",
        "docker": f"#!/bin/sh\n[ \"$1\" = load ] && exit 0\necho '{label}'\n",
        "python3": f"#!/bin/sh\necho \"$@\" >> \"$CHECKED\"\nexit {0 if tree else 1}\n",
    }
    for name, text in programs.items():
        (bin_ / name).write_text(text)
        (bin_ / name).chmod(0o755)
    return {"PATH": f"{bin_}{os.pathsep}/usr/bin{os.pathsep}/bin",
            "CHECKED": str(tmp_path / "checked"), "VER": "1.2.3"}


def test_a_loaded_image_is_used_only_if_it_is_this_trees_and_this_version(tmp_path):
    step = _step(_job("image"), "Load it, and hold it to this tree")

    code, printed, wrote = _run(step, _stand_ins(tmp_path, tree=True, label="1.2.3"), tmp_path)
    assert code == 0, printed
    assert wrote == "reused=true\n"
    # The tree's own guard is what judged it.
    assert (tmp_path / "checked").read_text().strip() == "scripts/check_image.py valvur:dev"

    # Built from another tree, or labelled another version: nothing is said, and the
    # step fails, which the job takes as "build it".
    for tree, label in ((False, "1.2.3"), (True, "1.2.2"), (True, "")):
        code, _, wrote = _run(step, _stand_ins(tmp_path, tree=tree, label=label), tmp_path)
        assert code != 0 and wrote == "", (tree, label)


def test_a_build_is_from_nothing_and_stamped_with_the_keys_time():
    for key in ("image", "rebuild"):
        job = _job(key)
        build = _named(job, "- name: Build ")
        assert "          EPOCH: ${{ steps.key.outputs.epoch }}\n" in build, key
        assert 'SOURCE_DATE_EPOCH="$EPOCH" \\\n' in build, key
        assert job.count("docker buildx bake dev --no-cache") == 1, key
        assert "cache-from" not in job and "cache-to" not in job, key
        assert "          fetch-depth: 0" in _steps(job)[0], key


def test_only_a_push_to_main_keeps_an_image_for_other_runs_and_only_one_it_built():
    job = _job("image")
    keep = _step(job, "Keep it for the runs that build the same image")

    assert (f"        if: github.event_name == 'push' && github.ref == 'refs/heads/main'"
            f" && {BUILT_HERE}\n") in keep
    assert f"          name: {KEYED}\n" in keep
    assert "          retention-days: 7\n" in keep
    # A push that starts this workflow is a push to `main`, and nothing else is.
    triggers = CI.split("\non:\n", 1)[1].split("\n\n", 1)[0]
    assert triggers == "  push:\n    branches: [main]\n  pull_request:"
    # The run's own copy, for its own jobs, is kept a day whoever built it.
    own = [step for step in _steps(job) if "          name: image-${{ matrix.arch }}\n" in step]
    assert len(own) == 1 and "\n        if:" not in own[0]
    assert "          retention-days: 1\n" in own[0]


def test_the_image_kept_under_a_key_is_the_build_of_the_job_that_keeps_it():
    """A re-run repeats some jobs and keeps the others' results. The image under a key
    is never one of those: the step that keeps it follows the build and the save in
    one job, runs only if that job built, and nothing between them writes the file."""
    steps = _steps(_job("image"))
    names = [step.splitlines()[0] for step in steps]
    build = names.index("- name: Build (the version label drives the F1.9 compatibility check)")
    save = names.index("- name: Save it for the jobs that use it")
    keep = names.index("- name: Keep it for the runs that build the same image")

    assert build < save < keep == len(steps) - 1
    assert "        run: docker save valvur:dev | gzip -1 > image.tar.gz\n" in steps[save]
    assert "          path: image.tar.gz\n" in steps[keep]
    for step in steps[build:]:
        assert "download-artifact" not in step and "docker load" not in step
    for step in (steps[build], steps[save], steps[keep]):
        assert BUILT_HERE in re.search(r"(?m)^        if: (.+)$", step)[1]
    # The key is this job's own reading of this checkout, too.
    assert f"          name: {KEYED}\n" in steps[keep]
    assert "needs." not in _job("image").split("\n  # ", 1)[0]


def test_the_job_says_which_image_it_used_and_how_it_came_by_it(tmp_path):
    job = _job("image")
    step = _step(job, "The image this run uses, and how it came by it")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "docker").write_text("#!/bin/sh\necho sha256:abc\n")
    (bin_ / "docker").chmod(0o755)
    env = {"PATH": f"{bin_}{os.pathsep}/usr/bin{os.pathsep}/bin", "ARCH": "arm64",
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}

    code, printed, wrote = _run(step, {**env, "REUSED": "true", "SEED": "41"}, tmp_path)
    assert code == 0 and wrote == "id_arm64=sha256:abc\n"
    assert "image (arm64): reused, built by run 41 on main: sha256:abc" in printed

    code, printed, _ = _run(step, {**env, "REUSED": "", "SEED": "41"}, tmp_path)
    assert code == 0
    assert "image (arm64): built from nothing in this run: sha256:abc" in printed
    declared = job.split("\n    outputs:\n", 1)[1].split("\n    steps:\n", 1)[0]
    assert re.findall(r"(?m)^      (\w+): \$\{\{ steps\.id\.outputs\.(\w+) \}\}$", declared) == [
        ("id_amd64", "id_amd64"), ("id_arm64", "id_arm64")]


def _matrix(job: str) -> list[tuple[str, str]]:
    """A job's legs, as (architecture, runner)."""
    return re.findall(r"(?m)^          - arch: (\w+)\n            runner: (\S+)$", job)


def test_the_second_build_is_made_in_every_run_and_takes_nothing_from_another(tmp_path):
    job = _job("rebuild")

    assert "\n    needs:" not in job and "\n    if:" not in job
    assert not [step for step in _steps(job) if re.search(r"(?m)^        if:", step)]
    assert "download-artifact" not in job and "ci_reuse.py seed" not in job
    assert "docker load" not in job
    assert "        run: python3 scripts/ci_reuse.py key \"$ARCH\" \"$VER\"\n" in job
    assert "BAKE_TAG=second docker buildx bake dev --no-cache" in job
    assert "      fail-fast: false\n" in job


def test_every_architecture_whose_image_a_run_may_reuse_is_built_again(tmp_path):
    """The image job reuses arm64's image as it reuses amd64's, so each is built from
    nothing beside it, on the runner the image job uses for it. Before the image was
    reused, every run built arm64 from nothing, and a run still does."""
    job = _job("rebuild")
    build = _step(job, "Build it, without cache")

    assert _matrix(job) == _matrix(_job("image")) == [
        ("amd64", "ubuntu-26.04"), ("arm64", "ubuntu-26.04-arm")]
    assert "    runs-on: ${{ matrix.runner }}\n" in job
    declared = job.split("\n    outputs:\n", 1)[1].split("\n    steps:\n", 1)[0]
    assert re.findall(r"(?m)^      (\w+): \$\{\{ steps\.build\.outputs\.(\w+) \}\}$", declared) == [
        ("id_amd64", "id_amd64"), ("id_arm64", "id_arm64")]
    assert "          ARCH: ${{ matrix.arch }}\n" in build
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "docker").write_text("#!/bin/sh\n[ \"$1\" = buildx ] && exit 0\necho sha256:abc\n")
    (bin_ / "docker").chmod(0o755)
    env = {"PATH": f"{bin_}{os.pathsep}/usr/bin{os.pathsep}/bin", "VER": "1.2.3",
           "EPOCH": "1000000"}
    for arch in ("amd64", "arm64"):
        code, printed, wrote = _run(build, {**env, "ARCH": arch}, tmp_path)
        assert code == 0, printed
        assert wrote == f"id_{arch}=sha256:abc\n"


def _ids(**changed: str) -> dict[str, str]:
    """What the comparison is given: on each architecture, the id of the image the run
    used and of the one built again, the same unless `changed` says otherwise."""
    ids = {"first_amd64": "sha256:a", "second_amd64": "sha256:a",
           "first_arm64": "sha256:b", "second_arm64": "sha256:b"}
    return {**ids, **changed}


def test_the_comparison_is_between_the_image_the_run_used_and_the_second_build(tmp_path):
    job = _job("reproducible")
    step = _steps(job)[-1]

    assert "\n    needs: [image, rebuild]\n" in job
    assert "\n    if: ${{ !cancelled() }}\n" in job
    for needed in ("image", "rebuild"):
        assert f"        if: needs.{needed}.result != 'success'\n" in job, needed
    assert re.findall(r"(?m)^          (\w+): \$\{\{ needs\.(\w+)\.outputs\.(\w+) \}\}$", step) == [
        ("first_amd64", "image", "id_amd64"), ("second_amd64", "rebuild", "id_amd64"),
        ("first_arm64", "image", "id_arm64"), ("second_arm64", "rebuild", "id_arm64")]
    assert re.search(r"(?m)^          for arch in (.+); do$", step)[1].split() == ["amd64", "arm64"]
    env = {"GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}

    code, printed, _ = _run(step, {**env, **_ids()}, tmp_path)
    assert code == 0, printed
    for line in ("amd64 first  sha256:a", "amd64 second sha256:a",
                 "arm64 first  sha256:b", "arm64 second sha256:b"):
        assert line in printed


def test_two_images_on_either_architecture_fail_the_comparison_and_it_says_which(tmp_path):
    """A green amd64 does not hide a red arm64, nor the other way: both are compared
    and printed before the step ends."""
    step = _steps(_job("reproducible"))[-1]
    env = {"GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}

    for arch, other in (("amd64", "arm64"), ("arm64", "amd64")):
        for changed in ({f"second_{arch}": "sha256:other"}, {f"second_{arch}": ""},
                        {f"first_{arch}": ""}, {f"first_{arch}": "", f"second_{arch}": ""}):
            code, printed, _ = _run(step, {**env, **_ids(**changed)}, tmp_path)
            assert code == 1, changed
            assert f"::error::two builds of one tree on {arch}" in printed, changed
            assert f"::error::two builds of one tree on {other}" not in printed, changed
            assert f"{other} first " in printed and f"{other} second " in printed
    code, printed, _ = _run(step, {**env, **_ids(second_amd64="x", second_arm64="y")}, tmp_path)
    assert code == 1 and printed.count("::error::two builds of one tree on") == 2


def test_no_step_of_these_jobs_puts_an_expression_in_a_scripts_text():
    """What a run reads from another reaches the shell as a variable (zizmor's template
    injection): a key, a run's number, an image's id."""
    for key in ("image", "rebuild", "reproducible", "e2e-verdict"):
        for step in _steps(_job(key)):
            for marker in ("        run: |\n", "        run: "):
                if marker in step:
                    script = step.split(marker, 1)[1]
                    script = script if marker.endswith("|\n") else script.splitlines()[0]
                    assert "${{" not in script, (key, step.splitlines()[0])
                    break
