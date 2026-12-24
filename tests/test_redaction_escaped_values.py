"""F5.7 where a secret's value is one JSON has to escape.

`raw/` holds each Scanner's own JSON. A value with a newline, a quote or a
backslash is written there escaped, so looking for the value as Gitleaks reports
it, decoded, finds nothing to remove. A private key is exactly such a value.
"""

import base64
import json

import pytest
from conftest import GoldenRunner

from valvur import scan
from valvur.adapters import GitleaksAdapter
from valvur.rawoutput import scrub, secrets_in

#: An invented key block, assembled here so that no file of the repository holds
#: one: the shape of a real key, and no key.
_ARMOUR = "EXAMPLE " + "PRIVATE" + " KEY"
_BODY = [base64.b64encode(f"invented for a test, line {n} of two, and no key at all".encode())
         .decode() for n in (1, 2)]
KEY_LINES = (f"-----BEGIN {_ARMOUR}-----", *_BODY, f"-----END {_ARMOUR}-----")
MULTI_LINE = "\n".join(KEY_LINES)
QUOTED = "invented" + '"' + "value" + "\\" + "with-a-quote-and-a-backslash"


def _report(secret: str) -> str:
    return json.dumps([{
        "RuleID": "private-key", "Description": "Private Key",
        "File": "/workspace/deploy/id_example", "StartLine": 1,
        "Secret": secret, "Match": f"key = {secret}",
    }])


def _strings(value):
    """Every string a JSON document holds, decoded."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from _strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _strings(inner)


@pytest.mark.parametrize("secret", [MULTI_LINE, QUOTED], ids=["multi-line", "quoted"])
def test_a_value_json_escapes_is_removed_from_raw_output(secret):
    report = _report(secret)

    scrubbed = scrub(report, secrets_in(report))

    assert not [s for s in _strings(json.loads(scrubbed)) if secret in s]
    assert "REDACTED:" in scrubbed


@pytest.mark.parametrize("secret", [MULTI_LINE, QUOTED], ids=["multi-line", "quoted"])
def test_what_is_not_a_secret_is_left_byte_for_byte(secret):
    """`raw/` is the Scanner's own output: only the value changes."""
    report = _report(secret)

    scrubbed = scrub(report, secrets_in(report))

    untouched = report[:report.index('"Secret"')]
    assert scrubbed.startswith(untouched)
    # The Match is itself a value Gitleaks reports, so it goes whole.
    assert json.loads(scrubbed)[0]["Match"].startswith("[REDACTED:")


def test_no_file_of_the_results_folder_holds_a_multi_line_secret(workspace):
    runner = GoldenRunner(gitleaks=_report(MULTI_LINE))

    scan(workspace, runner=runner, adapters=[GitleaksAdapter()], profile="quick")

    for path in (workspace / ".security-scan").rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for line in KEY_LINES[1:3]:
            assert line not in text, f"a line of the key is in {path.name}"
