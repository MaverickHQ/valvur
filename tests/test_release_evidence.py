"""R52.3 (D82q; the owner, 2026-11-24): the release's evidence is attested, by the jobs
that could already sign (04, Requirement 10).

`stage` attests the four SBOMs it writes, on the digest it signed. `artifact` verifies
each type by the run's own identity and holds each file to be what was attested.
`notes` writes the release's VEX document from both legs' verdicts and reads it back;
it holds `contents: read` and cannot sign. `promote`, after the brake, attests the
document when there is one, before anything that cannot be taken back, and attaches it.
No job gains a grant.

`release.yml` is read as a file, as the release constraint tests read it. In its own
file: the constraint suite stays at 54 tests.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RELEASE = REPO / ".github" / "workflows" / "release.yml"
IDENTITY = ('--certificate-identity "https://github.com/${GITHUB_REPOSITORY}'
            '/.github/workflows/release.yml@${GITHUB_REF}"')
ISSUER = "--certificate-oidc-issuer https://token.actions.githubusercontent.com"
#: Every job's grants, as they stood before R52.3 and as they stand after it.
GRANTS = {
    "verify": ["contents: read", "checks: read"],
    "build": ["contents: read", "packages: write"],
    "stage": ["contents: read", "packages: write", "id-token: write", "attestations: write"],
    "artifact": ["contents: read", "packages: read"],
    "notes": ["contents: read"],
    "promote": ["contents: write", "packages: write", "id-token: write"],
    "registry": ["contents: read", "id-token: write"],
}


def _job(name: str) -> str:
    text = RELEASE.read_text()
    start = re.search(rf"^  {re.escape(name)}:\n", text, re.M)
    assert start, f"no job {name}"
    end = re.search(r"^  [a-z][a-z-]*:\n", text[start.end():], re.M)
    return text[start.start(): start.end() + (end.start() if end else len(text))]


def _steps(job: str) -> list[str]:
    body = job[job.index("    steps:\n"):]
    return ["      - " + step for step in re.split(r"^      - ", body, flags=re.M)[1:]]


def _step(job: str, name: str) -> tuple[int, str]:
    steps = _steps(_job(job))
    index = next(i for i, step in enumerate(steps) if f"name: {name}\n" in step)
    return index, steps[index]


def _named(job: str, start: str) -> int:
    return next(i for i, step in enumerate(_steps(_job(job))) if f"name: {start}" in step)


def test_no_job_holds_a_grant_it_did_not_hold():
    jobs = re.findall(r"^  ([a-z][a-z-]*):\n", RELEASE.read_text().split("\njobs:\n", 1)[1],
                      re.M)
    assert jobs == list(GRANTS)
    for name, held in GRANTS.items():
        grant = re.search(r"^    permissions:\n((?:      .*\n)+)", _job(name), re.M)
        assert grant, f"{name}: no job-level permissions"
        assert [line.split("#")[0].strip() for line in grant[1].splitlines()] == held, name


def test_stage_attests_the_four_sboms_on_the_digest_it_signed():
    index, step = _step("stage", "Attest the four SBOMs on the image's digest")

    assert "          DIGEST: ${{ steps.push.outputs.digest }}\n" in step
    assert "for arch in amd64 arm64; do" in step
    assert ('cosign attest --yes --type cyclonedx \\\n'
            '              --predicate "valvur-$VERSION.linux-$arch.cdx.json" "$IMAGE@$DIGEST"'
            ) in step
    assert ('cosign attest --yes --type spdxjson \\\n'
            '              --predicate "valvur-$VERSION.linux-$arch.spdx.json" "$IMAGE@$DIGEST"'
            ) in step
    assert step.count("cosign attest ") == 2 and "${{" not in step.split("        run: |")[1]
    # After the files are written and the image is signed, before they are uploaded.
    steps = _steps(_job("stage"))
    assert any("cosign sign --yes" in before for before in steps[:index])
    assert "          name: sbom\n" in steps[index + 1]


def test_artifact_verifies_each_type_and_holds_each_file_to_be_what_was_attested():
    index, step = _step(
        "artifact", "The four SBOMs are attested on the digest, each as the file stage wrote")

    assert "for type in cyclonedx:cdx spdxjson:spdx; do" in step
    assert 'cosign verify-attestation "$IMAGE@$DIGEST" --type "${type%%:*}"' in step
    assert IDENTITY in step and ISSUER in step
    assert ('python3 scripts/attested.py --digest "$DIGEST" '
            '"$RUNNER_TEMP/attested-${type##*:}.jsonl"') in step
    for arch in ("amd64", "arm64"):
        assert f'"$RUNNER_TEMP/sbom/valvur-$VERSION.linux-{arch}.${{type##*:}}.json"' in step
    # The files are the ones `stage` uploaded, and the image is pulled and logged in first.
    steps = _steps(_job("artifact"))
    assert "          name: sbom\n          path: ${{ runner.temp }}/sbom\n" in steps[index - 1]
    assert index > _named("artifact", "Pull the image by the digest stage signed")
    # Before the suites: a release whose evidence does not verify stops early.
    assert index < _named("artifact", "The constraint suite and the whole e2e suite")


def test_artifact_puts_nothing_it_downloads_into_the_tree_its_self_scan_reads():
    """Rehearsal 51747359478: the SBOMs were downloaded into `sbom/` in the checkout, and
    the self-scan gate read the image's components as the tree's own, on both legs. What
    this job downloads lands outside the checkout, or in `dist/`, which git ignores."""
    steps = _steps(_job("artifact"))
    assert _named("artifact", "The self-scan gate, against the artifact") > 0
    paths = [re.search(r"^          path: (.+)$", step, re.M)
             for step in steps if "actions/download-artifact@" in step]
    assert len(paths) == 2 and all(paths), "every download names where it lands"
    for path in paths:
        assert path[1] == "dist" or path[1].startswith("${{ runner.temp }}/"), path[1]
    assert "dist/" in (REPO / ".gitignore").read_text().split()


def test_notes_writes_the_document_reads_it_back_and_cannot_sign():
    notes = _job("notes")
    _, step = _step("notes", "Write the release's VEX document, when there is something to state")

    assert ('python3 scripts/image_vex.py --image "$IMAGE" --digest "$DIGEST" \\\n'
            '            --release "$VERSION" --out "valvur-$VERSION.openvex.json" \\\n'
            '            gates/image-gate-amd64/image-gate.json '
            'gates/image-gate-arm64/image-gate.json') in step
    assert 'echo "document=false" >> "$GITHUB_OUTPUT"' in step
    assert 'echo "document=true" >> "$GITHUB_OUTPUT"' in step
    assert 'assert document["statements"]' in step
    assert "      vex: ${{ steps.vex.outputs.document }}\n" in notes
    assert "cosign" not in notes.replace("it cannot sign", "") and "id-token" not in notes
    upload = _steps(notes)[-1]
    assert "        if: steps.vex.outputs.document == 'true'\n" in upload
    assert "          name: vex\n" in upload and "if-no-files-found: error" in upload


def test_promote_attests_the_document_only_when_there_is_one_and_before_the_re_tag():
    index, step = _step(
        "promote", "Attest the VEX document on the image's digest, when there is one")
    steps = _steps(_job("promote"))

    assert "        if: needs.notes.outputs.vex == 'true'\n" in step
    assert ('cosign attest --yes --type openvex \\\n'
            '            --predicate "valvur-$VERSION.openvex.json" "$IMAGE@$DIGEST"') in step
    assert 'cosign verify-attestation "$IMAGE@$DIGEST" --type openvex' in step
    assert IDENTITY in step and ISSUER in step
    assert ('python3 scripts/attested.py --digest "$DIGEST" '
            '"$RUNNER_TEMP/attested-openvex.jsonl"') in step
    assert index < _named("promote", "Promote by re-tagging the signed digest")
    assert index < _named("promote", "Publish to PyPI")
    # cosign and the document arrive only when there is a document.
    for needed in ("          name: vex\n", "uses: sigstore/cosign-installer@"):
        fetched = next(s for s in steps[:index] if needed in s)
        assert "        if: needs.notes.outputs.vex == 'true'\n" in fetched


def test_promote_attaches_the_document_when_there_is_one_and_nothing_when_there_is_none():
    _, step = _step("promote", "Create the GitHub release")

    assert ('          VEX=()\n'
            '          if [ -f "valvur-$VERSION.openvex.json" ]; then\n'
            '            VEX=("valvur-$VERSION.openvex.json")\n'
            '          fi\n') in step
    created = step[step.index('gh release create "$TAG" $EXTRA'):]
    assert '            "${VEX[@]}" \\\n            provenance/*.intoto.jsonl' in created
    for arch in ("amd64", "arm64"):
        for kind in ("cdx", "spdx"):
            assert f'"valvur-$VERSION.linux-{arch}.{kind}.json"' in created
