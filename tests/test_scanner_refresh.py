"""R16.3: the monthly Scanner refresh (D34, N3.5).

Dependabot moves a Scanner's pin on `main`; nothing then tells the owner a release
would ship it. `refresh.yml` compares `main`'s pins with the latest release's, by the
parser `test_scanner_pins.py` holds the image to, and when they differ runs the Score
and, if no track fell, dispatches a rehearsal and opens one issue for the owner to
tag. The tag stays the owner's.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "scanner_pins.py"
WORKFLOW = REPO / ".github" / "workflows" / "refresh.yml"


def _pins():
    spec = importlib.util.spec_from_file_location("scanner_pins", SCRIPT)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["scanner_pins"] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def test_the_pin_test_and_the_refresh_read_pins_with_one_parser():
    from test_scanner_pins import _image_pins

    assert _pins().pins(_pins().in_tree(REPO)) == _image_pins()


def test_the_pins_at_a_git_ref_are_read_from_that_ref():
    """What a release shipped is read from its tag, not the working tree."""
    if subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                      capture_output=True, check=False).returncode:
        pytest.skip("not a git checkout")
    scanner_pins = _pins()
    committed = subprocess.run(["git", "-C", str(REPO), "diff", "--quiet", "HEAD", "--",
                                "Dockerfile", "requirements-checkov.txt",
                                "requirements-zizmor.txt"], check=False).returncode == 0
    if not committed:
        pytest.skip("the pins have uncommitted changes here")

    assert scanner_pins.pins(scanner_pins.at_ref(REPO, "HEAD")) == \
        scanner_pins.pins(scanner_pins.in_tree(REPO))


def test_each_scanner_whose_pin_moved_is_named_with_both_versions():
    moved = _pins().changed({"trivy": "0.74.0", "syft": "1.52.0", "zizmor": "1.30.1"},
                            {"trivy": "0.75.0", "syft": "1.52.0", "gitleaks": "8.30.0"})

    assert moved == {"trivy": ["0.74.0", "0.75.0"], "zizmor": ["1.30.1", None],
                     "gitleaks": [None, "8.30.0"]}


def test_the_command_writes_what_moved_for_the_workflow(tmp_path, capsys):
    """`--since <ref>`: what moved, as JSON, and `changed=` for `$GITHUB_OUTPUT`."""
    if subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                      capture_output=True, check=False).returncode:
        pytest.skip("not a git checkout")
    output = tmp_path / "github-output"

    assert _pins().main(["--since", "HEAD", "--github-output", str(output)]) == 0

    said = json.loads(capsys.readouterr().out)
    assert set(said) == {"since", "moved"} and said["since"] == "HEAD"
    assert re.search(r"^changed=(true|false)$", output.read_text(), re.M)


# ------------------------------------------------------------- refresh.yml

def _workflow() -> str:
    return WORKFLOW.read_text()


def test_it_runs_on_the_first_monday_of_each_month_and_on_dispatch():
    """Cron cannot say *the first Monday*: a day of the month and a day of the week
    together mean either. So it wakes each Monday, and its first step lets the first
    seven days of the month through, and a dispatch always."""
    text = _workflow()

    [cron] = re.findall(r'^\s+- cron: "([^"]+)"', text, re.M)
    assert cron.split()[2:] == ["*", "*", "1"]
    assert "workflow_dispatch:" in text
    when = text[text.index("id: when"):text.index("- name: What moved since")]
    assert '"$EVENT" = "workflow_dispatch"' in when
    assert "python3 scripts/first_monday.py" in when


FIRST_MONDAY = REPO / "scripts" / "first_monday.py"


def _first_monday(now: str) -> str:
    done = subprocess.run([sys.executable, str(FIRST_MONDAY), "--now", now],
                          capture_output=True, text=True, check=True)
    return done.stdout.strip()


@pytest.mark.parametrize(("now", "said"), [
    ("2026-12-07T05:23:00Z", "true"),     # Monday the 7th, on time
    ("2026-12-07T17:07:18Z", "true"),     # as it really started, 11 hours 44 minutes late
    ("2026-12-08T00:10:00Z", "true"),     # the same run, started after midnight
    ("2026-12-14T22:48:16Z", "false"),    # the second Monday, as it really started
    ("2026-12-15T00:10:00Z", "false"),
    ("2027-06-01T00:10:00Z", "false"),    # Monday 31 May's run, started on Tuesday the 1st
    ("2027-06-07T19:00:00Z", "true"),
    ("2027-03-01T05:23:00Z", "true"),     # a month that begins on a Monday
    ("2027-03-07T23:59:00Z", "true"),     # its run, six days late: still Monday the 1st's
    ("2027-03-08T05:23:00Z", "false"),
])
def test_a_late_run_is_judged_by_the_monday_it_was_scheduled_for(now, said):
    """GitHub starts this repository's schedules late: the refresh's run of 2026-12-14
    started at 22:48 UTC, 17 hours 25 minutes after its cron time and 72 minutes before
    midnight. The step read the clock's day of the month, so a run for Monday the 7th that
    started after midnight would have read the 8th and done nothing, in silence, and one
    for Monday the 31st would have read the 1st and acted a week early."""
    assert _first_monday(now) == said


def test_the_first_monday_is_asked_of_a_file_the_checkout_brought():
    """The script is read from the checkout, so the checkout comes first, as it must for
    the local actions (`test_a_local_action_is_found_because_its_checkout_always_runs`).
    And the clock's own day is no longer asked."""
    text = _workflow()

    assert text.index("uses: actions/checkout@") < text.index("scripts/first_monday.py")
    assert not re.search(r"date -u \+%-?d", text)


def test_its_permissions_are_what_it_does_and_no_more():
    text = _workflow()
    top = text.split("\njobs:", 1)[0]
    job = text.split("\njobs:", 1)[1]

    assert re.search(r"^permissions:\n  contents: read\n", top, re.M)
    granted = set(re.findall(r"^      (\w[\w-]*): (read|write)", job, re.M))
    # Since R28.4 (D64c) it writes a `release/` branch and opens a pull request of it.
    assert granted == {("contents", "write"), ("issues", "write"), ("actions", "write"),
                       ("pull-requests", "write")}


def test_it_compares_scores_rehearses_and_opens_one_issue_in_that_order():
    text = _workflow()
    order = [text.index(marker) for marker in (
        "scripts/scanner_pins.py --since",
        "scripts/eval.py",
        "gh workflow run release.yml",
        "gh issue create")]

    assert order == sorted(order)
    assert "--compare tests/eval/baseline.json" in text
    assert "steps.pins.outputs.changed == 'true'" in text
    assert "gh issue list --state open" in text           # one issue, commented on after
    rehearse = text[text.index("- name: Rehearse"):text.index("gh workflow run release.yml")]
    assert "success()" in rehearse and "steps.score.outcome == 'success'" in rehearse


def test_it_never_tags_pushes_or_publishes():
    """The tag and the brake are the owner's (ADR-0020)."""
    text = _workflow()

    assert not re.search(r"git (tag|push)\b", text)
    assert "packages: write" not in text
    # `contents: write` since R28.4 is for one `release/` branch, written through the
    # API by `signed_push.py`, which refuses any other ref (`test_refresh_release_pr`).
    assert text.count("contents: write") == 1 and "scripts/signed_push.py" in text
