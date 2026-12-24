"""R53.10: the README's screens are the CLI's own output, and hold nothing private.

`scripts/media/capture.py` runs the CLI in repositories of the acceptance set and writes
what it printed, one screen a file, under `docs/media/`. `scripts/media/compose.py` sets
those files as the README's images and changes no character of them. These tests read
the committed screens: each shows what the README says of it, no path of the machine
that made it and nothing a secret scanner would flag. The end-to-end test records them
again and finds the same lines, so a screen cannot drift from the CLI unseen.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest
from tracked import files

REPO = Path(__file__).resolve().parent.parent
MEDIA = REPO / "docs" / "media"
#: What a screen holds that differs from one recording to the next: the day the
#: package-name index was built, the Results Folder's generation, and how many
#: advisories the day's database holds for repository 2's old pins.
VOLATILE = ((re.compile(r"\d{4}-\d{2}-\d{2}"), "<date>"),
            (re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"), "<generation>"),
            (re.compile(r"^\d+ (?=finding\(s\); showing|more not shown)", re.M), "<n> "))


def _capture():
    spec = importlib.util.spec_from_file_location(
        "media_capture", REPO / "scripts" / "media" / "capture.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules[spec.name] = module  # type: ignore[union-attr]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def _steady(text: str) -> str:
    for pattern, name in VOLATILE:
        text = pattern.sub(name, text)
    return text


def test_the_script_uses_the_standard_library_alone():
    for path in (REPO / "scripts" / "media" / "capture.py",
                 REPO / "scripts" / "acceptance" / "generate.py",
                 REPO / "scripts" / "fixtures.py"):
        tree = ast.parse(path.read_text())
        names = {alias.name.split(".")[0] for node in ast.walk(tree)
                 if isinstance(node, ast.Import) for alias in node.names}
        names |= {node.module.split(".")[0] for node in ast.walk(tree)
                  if isinstance(node, ast.ImportFrom) and node.module and not node.level}
        assert names - {"generate", "fixtures", "__future__"} <= sys.stdlib_module_names, \
            (path, names)


def test_a_screen_is_each_command_as_typed_and_what_it_printed_with_the_path_neutral(
        tmp_path, monkeypatch):
    capture = _capture()
    workspace = tmp_path / "somewhere" / "acceptance-8"
    said = subprocess.CompletedProcess(
        [], 0, stdout=f"findings: 1 active\nresults: {workspace}/.security-scan\n", stderr="")
    monkeypatch.setattr(capture.subprocess, "run", lambda *a, **k: said)

    text = capture.record(capture.Screen("8", (capture.Step(("scan", ".")),)), workspace)

    assert text == ("~/acceptance-8 $ valvur scan .\n"
                    "findings: 1 active\n"
                    "results: ~/acceptance-8/.security-scan\n")


def test_a_screen_holds_what_the_cli_printed_and_not_its_progress(tmp_path, monkeypatch):
    """Progress goes to stderr and depends on this machine's cache: the first run on a
    machine says it fetched a database. A screen is stdout alone."""
    capture = _capture()
    said = subprocess.CompletedProcess([], 0, stdout="findings: 2 active\n",
                                       stderr="  fetching the OSV database for npm\n")
    monkeypatch.setattr(capture.subprocess, "run", lambda *a, **k: said)

    text = capture.record(capture.Screen("8", (capture.Step(("scan", ".")),)),
                          tmp_path / "acceptance-8")

    assert text == "~/acceptance-8 $ valvur scan .\nfindings: 2 active\n"


def test_a_screen_is_recorded_as_a_terminal_shows_it_wherever_it_is_recorded(
        tmp_path, monkeypatch):
    """Under GitHub Actions the gate prints each failure as a workflow annotation,
    `::error::`, which no reader's terminal shows. CI's end-to-end lanes record the
    screens again, so the CLI is run without that variable and with the rest."""
    capture = _capture()
    seen = []

    def run(argv, **kwargs):
        seen.append(kwargs["env"])
        return subprocess.CompletedProcess([], 0, stdout="gate: passed\n", stderr="")

    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("VALVUR_IMAGE", "valvur:dev")
    monkeypatch.setattr(capture.subprocess, "run", run)

    capture.record(capture.Screen("8", (capture.Step(("gate",)),)), tmp_path / "acceptance-8")

    assert "GITHUB_ACTIONS" not in seen[0] and seen[0]["VALVUR_IMAGE"] == "valvur:dev"


def test_a_step_run_to_set_the_scene_is_not_on_the_screen(tmp_path, monkeypatch):
    capture = _capture()
    ran = []

    def run(argv, **_):
        ran.append(argv[3:])
        return subprocess.CompletedProcess([], 0, stdout="said\n", stderr="")

    monkeypatch.setattr(capture.subprocess, "run", run)

    text = capture.record(
        capture.Screen("2", (capture.Step(("scan", "."), shown=False),
                             capture.Step(("findings", "--limit", "3")))),
        tmp_path / "acceptance-2")

    assert ran == [["scan", "."], ["findings", "--limit", "3"]]
    assert text == "~/acceptance-2 $ valvur findings --limit 3\nsaid\n"


def test_a_step_piped_to_grep_shows_the_pipe_and_keeps_the_lines_that_match(
        tmp_path, monkeypatch):
    capture = _capture()
    said = subprocess.CompletedProcess(
        [], 0, stdout="status: findings\n\nleft this machine: nothing\nresults: here\n",
        stderr="")
    monkeypatch.setattr(capture.subprocess, "run", lambda *a, **k: said)

    text = capture.record(
        capture.Screen("8", (capture.Step(("status",), grep="left this machine"),)),
        tmp_path / "acceptance-8")

    assert text == ("~/acceptance-8 $ valvur status | grep 'left this machine'\n"
                    "left this machine: nothing\n")


def test_the_committed_screens_show_what_the_readme_says_of_them():
    capture = _capture()
    shown = {name: (MEDIA / f"{name}.txt").read_text(encoding="utf-8")
             for name in capture.SCREENS}

    assert list(shown) == ["check", "findings", "gate", "offline"]
    assert shown["check"].startswith(
        "~/acceptance-2 $ valvur check pip requests reqeusts aws-helper-sdk\n")
    assert re.search(r"^exists: pip requests — on PyPI", shown["check"], re.M)
    assert re.search(r"^near-miss: pip reqeusts — one character from the far more popular "
                     r"'requests'", shown["check"], re.M)
    assert re.search(r"^nonexistent: pip aws-helper-sdk — not on PyPI", shown["check"], re.M)
    assert "\n2 of 3 flagged. Do not add a flagged package" in shown["check"]
    assert re.search(r"^\d+ finding\(s\); showing 3, worst first\.$", shown["findings"], re.M)
    assert "AGENTS.md:5 — Hidden Unicode in an agent instruction file" in shown["findings"]
    assert "AGENTS.md:3 — Instruction-override directive in an agent file" in shown["findings"]
    assert re.search(r"^findings: \d+ active$", shown["gate"], re.M)
    assert "@hyperion-util/cookies was published as malicious" in shown["gate"]
    assert re.search(r"^gate: FAILED — 1 reason\(s\) above$", shown["gate"], re.M)
    assert shown["offline"].endswith("$ valvur status | grep 'left this machine'\n"
                                     "left this machine: nothing\n")


def test_the_committed_screens_hold_no_path_of_this_machine_and_no_secret():
    for path in files(REPO, "docs/media", "*.txt"):
        text = path.read_text(encoding="utf-8")
        for private in ("/Users/", "/home/", "/root", "/tmp/", "/private/",  # noqa: S108
                        "/var/folders", "C:\\"):
            assert private not in text, (path.name, private)
        for secret in (r"AKIA[0-9A-Z]{16}", r"gh[pousr]_[A-Za-z0-9]{36}",
                       r"sk-[A-Za-z0-9]{20}", r"xox[abp]-", "PRIVATE" + " KEY"):
            assert not re.search(secret, text), (path.name, secret)


@pytest.mark.e2e
def test_recording_again_prints_the_same_screens(tmp_path):
    capture = _capture()

    assert capture.main(["--out", str(tmp_path)]) == 0

    for name in capture.SCREENS:
        again = (tmp_path / f"{name}.txt").read_text(encoding="utf-8")
        assert _steady(again) == _steady((MEDIA / f"{name}.txt").read_text(encoding="utf-8")), \
            name
