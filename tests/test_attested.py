"""`scripts/attested.py`: is each file what a verified attestation attests? (R52.3; 04,
Requirement 10)

`cosign verify-attestation` holds the signer. It does not say what was signed: any
attestation of the type passes it. The release attaches four SBOMs and attests four, so
this holds each attached file to be the predicate of one of the verified statements
about the image's digest.

cosign is the boundary: these tests hand the script the envelopes cosign prints, one a
line, and never run cosign.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import attested  # noqa: E402

DIGEST = "sha256:" + "ab" * 32
SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "trivy"}]}


def _envelope(predicate: object, digest: str = DIGEST, kind: str = "cyclonedx") -> str:
    algorithm, _, value = digest.partition(":")
    statement = {"_type": "https://in-toto.io/Statement/v0.1",
                 "predicateType": f"https://example.test/{kind}",
                 "subject": [{"name": "ghcr.io/example/image", "digest": {algorithm: value}}],
                 "predicate": predicate}
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    return json.dumps({"payloadType": "application/vnd.in-toto+json", "payload": payload,
                       "signatures": [{"sig": "not read here"}]})


def _run(tmp_path: Path, envelopes: list[str], *documents: object) -> tuple[int, list[Path]]:
    printed = tmp_path / "attested.jsonl"
    printed.write_text("\n".join(envelopes) + "\n", encoding="utf-8")
    files = []
    for number, document in enumerate(documents):
        files.append(tmp_path / f"valvur-9.9.9.linux-{number}.cdx.json")
        # Indented, as Syft writes it: the comparison is of the JSON, not of the bytes.
        files[-1].write_text(json.dumps(document, indent=2), encoding="utf-8")
    code = attested.main(["--digest", DIGEST, str(printed), *map(str, files)])
    return code, files


def test_a_file_that_is_the_predicate_of_a_verified_statement_passes(tmp_path, capsys):
    code, files = _run(tmp_path, [_envelope(SBOM)], SBOM)

    assert code == 0
    assert capsys.readouterr().out == f"attested: {files[0].name}: attested on {DIGEST}\n"


def test_another_document_of_the_same_type_fails_and_is_named(tmp_path, capsys):
    other = SBOM | {"components": [{"name": "something else"}]}

    code, files = _run(tmp_path, [_envelope(SBOM)], SBOM, other)

    assert code == 1
    said = capsys.readouterr().out.splitlines()
    assert said[0].endswith(f"attested on {DIGEST}")
    assert said[1] == (f"attested: {files[1].name}: "
                       "NOT the predicate of any verified attestation")


def test_a_statement_about_another_digest_does_not_count(tmp_path):
    elsewhere = "sha256:" + "cd" * 32

    code, _ = _run(tmp_path, [_envelope(SBOM, digest=elsewhere)], SBOM)

    assert code == 1


def test_an_earlier_runs_attestation_on_the_same_digest_is_passed_over(tmp_path):
    earlier = SBOM | {"serialNumber": "urn:uuid:an-earlier-run"}

    code, _ = _run(tmp_path, [_envelope(earlier), _envelope(SBOM)], SBOM)

    assert code == 0


def test_a_predicate_cosign_wrapped_in_data_is_read_through_the_wrapping(tmp_path):
    wrapped = {"Data": json.dumps(SBOM), "Timestamp": "2026-12-25T00:00:00Z"}

    code, _ = _run(tmp_path, [_envelope(wrapped, kind="custom")], SBOM)

    assert code == 0


def test_what_cannot_be_read_exits_2_and_says_so(tmp_path, capsys):
    code, _ = _run(tmp_path, ["cosign printed no envelope here"], SBOM)

    assert code == 2
    assert "attested: cannot be read" in capsys.readouterr().err

    missing = attested.main(["--digest", DIGEST, str(tmp_path / "attested.jsonl"),
                             str(tmp_path / "no-such-file.cdx.json")])
    assert missing == 2
