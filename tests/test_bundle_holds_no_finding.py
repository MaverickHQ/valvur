"""`valvur doctor --bundle` after a rescan (28.3.6, SUPPORT.md).

The tarball is made to be attached to a public issue, and SUPPORT.md says it never
holds your findings. On a rescan `run.json` says which Finding went and which came,
by rule and path, so the tarball's copy keeps how many and drops which.
"""

import json
import tarfile

from conftest import GoldenRunner

from valvur import doctor, scan
from valvur.adapters import OpengrepAdapter

RULE = "valvur.python.tls-verify-disabled"


def _report(path: str) -> str:
    return json.dumps({"results": [{
        "check_id": RULE, "path": f"/workspace/{path}",
        "start": {"line": 1}, "end": {"line": 1},
        "extra": {"lines": "requests.get(url, verify=False)",
                  "message": "TLS verification is turned off",
                  "severity": "ERROR", "metadata": {"cwe": ["CWE-295"]}},
    }]})


def _rescanned(workspace):
    """One Finding fixed and another found, which is when `run.json` names both."""
    for name in ("billing_client.py", "ledger_client.py"):
        (workspace / name).write_text("requests.get(url, verify=False)\n", encoding="utf-8")
    for name in ("billing_client.py", "ledger_client.py"):
        scan(workspace, runner=GoldenRunner(opengrep=_report(name)),
             adapters=[OpengrepAdapter()], profile="quick")
    return workspace


def _members(archive) -> dict[str, bytes]:
    with tarfile.open(archive) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers()  # type: ignore[union-attr]
                if m.isfile()}


def test_the_rescan_s_own_record_names_both_findings(workspace):
    """The premise: without it the test below would pass for nothing."""
    record = json.loads((_rescanned(workspace) / ".security-scan" / "run.json").read_text())

    assert record["resolution"]["earlier"][0]["path"] == "billing_client.py"
    assert record["resolution"]["new"][0]["path"] == "ledger_client.py"


def test_the_bundle_names_no_finding_after_a_rescan(workspace, tmp_path):
    archive = doctor.bundle(_rescanned(workspace), [doctor.Check("runtime", "ok", "docker 29")],
                            tmp_path / "out")

    joined = b"".join(_members(archive).values())

    assert RULE.encode() not in joined, "the bundle names a Finding's rule"
    assert b"billing_client.py" not in joined and b"ledger_client.py" not in joined, (
        "the bundle names a Finding's path")


def test_the_bundle_still_says_how_many_went_and_came(workspace, tmp_path):
    archive = doctor.bundle(_rescanned(workspace), [doctor.Check("runtime", "ok", "docker 29")],
                            tmp_path / "out")

    record = json.loads(_members(archive)["run.json"])

    assert record["resolution"] == {"earlier": {"fixed": 1}, "new": 1}
    assert record["status"] == "findings" and record["findings"]["active"] == 1


def test_a_record_that_cannot_be_read_is_left_out_and_said(workspace, tmp_path):
    results = workspace / ".security-scan"
    results.mkdir()
    cut_short = '{"resolution": {"new": [{"rule": "x", "path": "y.py"'
    (results / "run.json").write_text(cut_short, encoding="utf-8")

    members = _members(doctor.bundle(workspace, [doctor.Check("runtime", "ok", "docker 29")],
                                     tmp_path / "out"))

    assert "run.json" not in members
    assert b"run.json could not be read" in members["doctor.txt"]
    assert b"y.py" not in members["doctor.txt"]
