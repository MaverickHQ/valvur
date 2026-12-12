"""R52.4: the OpenSSF Best Practices badge, earned, and the page that says so.

The owner submitted the form on 2026-12-12 and the badge is *passing*: project 18071 at
bestpractices.dev. The README shows it beside Scorecard's, `docs/BEST-PRACTICES.md` says
it is submitted and no longer leaves an answer waiting for the owner, and both owner
queues say the form is done.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "docs" / "BEST-PRACTICES.md"
ENTRY = "https://www.bestpractices.dev/projects/18071"
BADGE = f"[![OpenSSF Best Practices]({ENTRY}/badge)]({ENTRY})"


def test_the_readme_shows_the_badge_beside_scorecard_s():
    """One row of badges, each read from the service that measures it: this one from
    the entry the form's answers are in."""
    row = next(line for line in (REPO / "README.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("[![PyPI]("))

    assert BADGE in row
    assert row.index("[![OpenSSF Scorecard](") < row.index(BADGE) < row.index("[![Licence")


def test_the_page_says_the_form_is_submitted_and_where():
    opening = PAGE.read_text(encoding="utf-8").split("\n## ", 1)[0]

    assert f"]({ENTRY})" in opening
    assert "2026-12-12" in opening and "*passing*" in opening
    assert "for the owner to paste" not in opening


def test_no_answer_waits_for_the_owner():
    """Six answers were the owner's to give: of reports received, of their own
    knowledge, and of the advisories with no fix. Each now says what the owner said."""
    page = PAGE.read_text(encoding="utf-8")
    waiting = re.findall(r"^- \*\*(\w+)\*\*: [^\n]*for the owner to (?:confirm|judge)", page, re.M)

    assert waiting == []
    for criterion in ("report_responses", "enhancement_responses",
                      "vulnerability_report_response", "know_secure_design",
                      "know_common_errors", "vulnerabilities_fixed_60_days"):
        line = re.search(rf"^- \*\*{criterion}\*\*: (.+)$", page, re.M)[1]
        assert "the owner" in line, criterion


def test_the_page_claims_no_review_the_repository_has_not_had():
    """`repo_interim` asks for interim versions between releases, not for review, and no
    pull request has had a second person's (Scorecard's Code-Review says so)."""
    line = re.search(r"^- \*\*repo_interim\*\*: (.+)$", PAGE.read_text(encoding="utf-8"), re.M)[1]

    assert "reviewed" not in line
    assert "pull request" in line


def test_the_advisories_with_no_fix_are_named_where_they_are_recorded():
    line = re.search(r"^- \*\*vulnerabilities_fixed_60_days\*\*: (.+)$",
                     PAGE.read_text(encoding="utf-8"), re.M)[1]

    assert "CVE-2024-23342" in line and "orjson" in line
    assert "](../osv-scanner.toml)" in line and ".security-scan.toml" not in line


def test_both_owner_queues_say_the_form_is_done():
    for spec, row in (("valvur", r"^\| the OpenSSF Best Practices form .*$"),
                      ("signal-and-adoption", r"^\| the OpenSSF form .*$")):
        queue = (REPO / ".kiro" / "specs" / spec / "tasks.md").read_text(encoding="utf-8")
        found = re.search(row, queue, re.M)
        assert found, spec
        assert "done 2026-12-12" in found[0] and "18071" in found[0], spec
