"""R27.2: no manifest under `tests/` reads as one (D63a).

Scorecard's Vulnerabilities check runs OSV-Scanner over the repository and scored 0
on 44 advisories, 43 of them in manifests planted under `tests/fixtures` for valvur's
own tests to find (R27.1). So each is stored as `<name>.fixture`, a name no scanner
reads as a manifest, and `scripts/fixtures.py` copies a fixture with its real names
back. The one real advisory, python-ecdsa's in Checkov's lock, is recorded where
OSV-Scanner reads ignores, with its reason.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
from tracked import files

REPO = Path(__file__).resolve().parent.parent


@pytest.mark.e2e
def test_osv_scanner_reads_no_manifest_under_tests():
    """The checkout as OSV-Scanner walks it, by its git view, from the image and with
    no network: it reads the repository's own locks and nothing under `tests/`."""
    from valvur.runner import IMAGE, detect_runtime

    probe = subprocess.run(
        [detect_runtime(), "run", "--rm", "--network=none", "-v", f"{REPO}:/workspace:ro",
         "-e", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/tmp/none",
         "--entrypoint", "osv-scanner", IMAGE, "scan", "source", "--recursive",
         "--offline-vulnerabilities", "--format", "json", "/workspace"],
        capture_output=True, text=True, timeout=300, check=False)

    read = re.findall(r"^Scanned /workspace/(\S+) file", probe.stderr, re.M)
    assert "uv.lock" in read, f"the probe read nothing it should: {probe.stderr[-500:]}"
    assert [path for path in read if path.startswith("tests/")] == []


def test_the_helper_copies_a_fixture_with_its_real_names_and_leaves_the_tree(tmp_path):
    from fixture_copy import copy_fixture

    def stored_names() -> list[str]:
        fixture = REPO / "tests/fixtures/broken-repo"
        return sorted({p.relative_to(fixture).parts[0] for p in files(fixture)})

    stored = stored_names()
    copied = copy_fixture("broken-repo", tmp_path / "ws")

    names = {p.name for p in copied.iterdir()}
    assert {"requirements.txt", "requirements-ai.txt", "requirements-dev.txt",
            "package-lock.json"} <= names
    assert not any(name.endswith(".fixture") for name in names)
    assert stored_names() == stored


def test_no_manifest_under_tests_is_stored_under_its_real_name():
    """What OSV-Scanner reads as a manifest, by name, from its extractors' list of
    the ecosystems valvur's fixtures plant; the e2e test asks OSV-Scanner itself."""
    manifests = {"requirements.txt", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
                 "Pipfile.lock", "poetry.lock", "uv.lock", "Gemfile.lock", "composer.lock",
                 "Cargo.lock", "go.mod", "pom.xml", "gradle.lockfile", "packages.lock.json"}
    tracked = subprocess.run(["git", "-C", str(REPO), "ls-files", "tests"],
                             capture_output=True, text=True, check=True).stdout.splitlines()
    found = [path for path in tracked if Path(path).name in manifests
             or re.fullmatch(r"requirements[\w.-]*\.txt", Path(path).name)]
    assert found == [], found


def test_every_copy_of_a_fixture_goes_through_the_helper():
    """A test that copied a fixture with `shutil.copytree` would scan its manifests
    under their stored names and find nothing, silently."""
    copies = re.compile(r"copytree\([^,\n]*(?:fixtures|FIXTURES?\b|BROKEN)")
    for path in sorted([*files(REPO, "tests", "*.py"), *files(REPO, "scripts", "**/*.py")]):
        if path.name in {"fixtures.py", "fixture_copy.py"}:
            continue
        assert not copies.search(path.read_text()), f"{path.name} copies a fixture itself"


#: The advisories accepted in `osv-scanner.toml`, each the owner's decision: python-ecdsa's
#: since Checkov's lock first held it, and orjson's four of 2026-12-08 and 2026-12-10,
#: which have no fixed release (the owner, 2026-12-11, for one month).
ACCEPTED = {
    "PYSEC-2026-1325": "CVE-2024-23342",
    "PYSEC-2026-4403": "CVE-2026-111182",
    "PYSEC-2026-4404": "CVE-2026-111186",
    "PYSEC-2026-4405": "CVE-2026-111189",
    "PYSEC-2026-4406": "CVE-2026-120506",
}


def test_checkovs_accepted_advisories_are_recorded_once_where_osv_scanner_reads_ignores():
    """The real advisories in Checkov's lock that the owner has accepted, recorded in the
    file OSV-Scanner, and so Scorecard, reads. valvur runs OSV-Scanner without it and reads
    the ignore itself (R38, D77), and since each gives a reason and a review date, accepts
    it as a suppression; a second record in `.security-scan.toml` would be a second
    decision. One record each, then: on its review date it comes back in Scorecard and in
    valvur's own scan alike, and fails the gate there. Nothing else is ignored there, and
    none is accepted because it has a fix nobody applied: each reason says there is none."""
    import datetime
    import tomllib

    ignored = tomllib.loads((REPO / "osv-scanner.toml").read_text())["IgnoredVulns"]
    suppressed = tomllib.loads((REPO / ".security-scan.toml").read_text())["suppress"]

    assert sorted(entry["id"] for entry in ignored) == sorted(ACCEPTED)
    today = datetime.date.today()
    for entry in ignored:
        cve = ACCEPTED[entry["id"]]
        assert cve in entry["reason"], entry["id"]
        assert "no fix" in entry["reason"], f"{entry['id']} is accepted for another reason"
        review = entry["ignoreUntil"].date()
        assert today < review <= today + datetime.timedelta(days=366), entry["id"]
        assert not [s for s in suppressed if s["rule"] == cve], f"{cve} is recorded twice"
    ecdsa = next(entry for entry in ignored if entry["id"] == "PYSEC-2026-1325")
    assert "requirements-checkov.txt" in ecdsa["reason"] and "Revisit if" in ecdsa["reason"]
    orjson = [entry for entry in ignored if "orjson" in entry["reason"]]
    assert len(orjson) == 4
    assert all((entry["ignoreUntil"].date() - datetime.date(2026, 12, 11)).days <= 31
               for entry in orjson), "accepted for one month, not for a year"


@pytest.mark.e2e
def test_osv_scanner_honours_the_ignore_on_checkovs_lock():
    from valvur import osv_offline
    from valvur.runner import IMAGE, detect_runtime

    database = osv_offline.directory()
    if not (database / "osv-scalibr" / "PyPI" / "all.zip").is_file():
        pytest.skip("OSV's PyPI database is not in this cache; `valvur update` fetches it")
    probe = subprocess.run(
        [detect_runtime(), "run", "--rm", "--network=none", "-v", f"{REPO}:/workspace:ro",
         "-v", f"{database}:/cache/osv:ro", "-e", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/cache/osv",
         "--entrypoint", "osv-scanner", IMAGE, "scan", "source", "--lockfile",
         "requirements.txt:/workspace/requirements-checkov.txt", "--offline-vulnerabilities",
         "--format", "json"],
        capture_output=True, text=True, timeout=300, check=False)

    import json

    found = [v["id"] for result in json.loads(probe.stdout or "{}").get("results", [])
             for package in result["packages"] for v in package.get("vulnerabilities", [])]
    assert probe.returncode == 0, probe.stderr[-800:]
    assert "PYSEC-2026-1325" not in found and found == [], found
