"""F5.7 for a line two Scanners report.

Gitleaks finds a secret in a line; a static-analysis rule matches the same line and
quotes it as evidence. The secret's Finding is redacted where it is built. The
other Finding is built by an adapter that knows of no secret, so the value has to
leave once every Scanner's Findings are together.
"""

import json

from conftest import GoldenRunner

from valvur import scan
from valvur.adapters import GitleaksAdapter, OpengrepAdapter

#: An invented value, assembled here so that no file of the repository holds one.
SECRET = "invented" + "-token-" + "0123456789abcdef" * 2
LINE = f'requests.get(url, headers={{"Authorization": "Bearer {SECRET}"}}, verify=False)'

GITLEAKS = json.dumps([{
    "RuleID": "generic-api-key", "Description": "Generic API Key",
    "File": "/workspace/app.py", "StartLine": 3,
    "Secret": SECRET, "Match": f'"Bearer {SECRET}"',
}])
OPENGREP = json.dumps({"results": [{
    "check_id": "valvur.python.tls-verify-disabled",
    "path": "/workspace/app.py", "start": {"line": 3}, "end": {"line": 3},
    "extra": {"lines": LINE, "message": "TLS verification is turned off",
              "severity": "ERROR", "metadata": {"cwe": ["CWE-295"]}},
}]})


def _scanned(workspace):
    (workspace / "app.py").write_text(f"import requests\n\n{LINE}\n", encoding="utf-8")
    runner = GoldenRunner(gitleaks=GITLEAKS, opengrep=OPENGREP)
    scan(workspace, runner=runner, adapters=[GitleaksAdapter(), OpengrepAdapter()],
         profile="quick")
    return workspace / ".security-scan"


def test_no_file_of_the_results_folder_holds_a_secret_a_rule_quoted(workspace):
    results = _scanned(workspace)

    for path in results.rglob("*"):
        if path.is_file():
            assert SECRET not in path.read_text(encoding="utf-8"), (
                f"the secret is in {path.relative_to(results)}")


def test_the_rule_s_finding_keeps_its_evidence_around_the_secret(workspace):
    findings = json.loads((_scanned(workspace) / "findings.json").read_text())["findings"]

    quoted = next(f for f in findings if f["rule"] == "valvur.python.tls-verify-disabled")

    assert "verify=False" in quoted["evidence"]
    assert "[REDACTED:" in quoted["evidence"]


def test_its_fingerprint_is_the_one_the_unredacted_match_gives(workspace):
    """Identity is the match as the Scanner reported it (CLAUDE.md §8): redacting
    the evidence afterwards must not move a Fingerprint anyone has suppressed."""
    from valvur import fingerprint as fp

    findings = json.loads((_scanned(workspace) / "findings.json").read_text())["findings"]

    quoted = next(f for f in findings if f["rule"] == "valvur.python.tls-verify-disabled")

    assert quoted["fingerprint"] == fp.for_sast(
        "valvur.python.tls-verify-disabled", "app.py", LINE, 0)
