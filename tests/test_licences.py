"""Sub-phase 8.0 — the corrected licence claim (F10.4).

The original requirement said the image must contain no GPL component. No Linux
container can satisfy that: ours has 12, all from the base OS. What we control, and
what ADR-0005 actually cares about, is what valvur *deliberately installs*.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from check_image_licences import licences, offending


def _component(name, *licence_ids):
    return {"name": name, "version": "1.0",
            "licenses": [{"license": {"id": i}} for i in licence_ids]}


def test_a_deliberately_added_gpl_component_is_caught():
    """A check that cannot fail is not a check.

    This is the case the whole script exists for: someone adds a GPL tool as a
    Scanner, and the release gate must refuse it.
    """
    problems = offending([
        _component("hadolint", "GPL-3.0"),
        _component("trivy", "Apache-2.0"),
    ])

    assert problems == [("hadolint", "GPL-3.0")]


def test_lgpl_is_permitted():
    """We ship Opengrep (LGPL-2.1) as an unmodified binary invoked as a subprocess —
    aggregation, not a derivative work (ADR-0004). Flagging it would force us back
    onto Semgrep, whose rule licence was the reason we left."""
    assert offending([_component("opengrep", "LGPL-2.1")]) == []


def test_agpl_and_sspl_are_caught():
    """The licences that would matter most, and are easiest to acquire by accident."""
    problems = offending([
        _component("something", "AGPL-3.0"),
        _component("otherthing", "SSPL-1.0"),
    ])

    assert {name for name, _ in problems} == {"something", "otherthing"}


def test_a_compound_expression_containing_gpl_is_caught():
    """Real SBOMs contain 'MIT AND BSD-2-Clause AND GPL-2.0-or-later' — our own base
    image does, on musl-utils. A naive equality check would miss it."""
    problems = offending([_component("musl-utils", "MIT AND BSD-2-Clause AND GPL-2.0-or-later")])

    assert problems


def test_licences_reads_id_name_and_expression_forms():
    """Syft emits all three shapes; missing one would silently under-report."""
    assert licences({"licenses": [{"license": {"id": "MIT"}}]}) == {"MIT"}
    assert licences({"licenses": [{"license": {"name": "Apache 2.0"}}]}) == {"Apache 2.0"}
    assert licences({"licenses": [{"expression": "MIT OR GPL-2.0"}]}) == {"MIT OR GPL-2.0"}


@pytest.mark.e2e
def test_our_real_image_adds_no_gpl_component():
    """F10.4 as corrected, against the actual image — the one under test, not a
    literal `valvur:dev`. Found by 12b.2's first rehearsal: the artifact job
    points `VALVUR_IMAGE` at the signed release image, and this test went on
    asking the daemon for a local build that was not there. Until then the
    published image's licence composition had never been the thing checked."""
    from check_image_licences import DOCKERFILE, added_components, base_of

    from valvur.runner import IMAGE

    added = added_components(IMAGE, base_of(DOCKERFILE.read_text()))

    assert added, "the diff found nothing added — the comparison is broken"
    assert offending(added) == []


def _apk(name, version, *licence_ids):
    return {**_component(name, *licence_ids), "version": version,
            "purl": f"pkg:apk/alpine/{name}@{version}?arch=x86_64"}


def test_a_base_package_raised_past_the_base_is_still_the_base_s(monkeypatch):
    """`ALPINE_RAISE` raises a package the base carries to an advisory's fixed version:
    BusyBox 1.37.0-r31 to -r32 on 2026-12-03 (ca5a757). It is the base's GPL, disclosed
    in the SBOM, not a component valvur adds. A GPL package the base lacks still counts."""
    import check_image_licences

    sboms = {
        "image": [_apk("busybox", "1.37.0-r32", "GPL-2.0-only"),
                  _apk("musl", "1.2.5-r21", "MIT"),
                  _apk("hadolint", "2.12.0-r0", "GPL-3.0"),
                  _component("busybox", "GPL-2.0-only")],
        "base": [_apk("busybox", "1.37.0-r31", "GPL-2.0-only"), _apk("musl", "1.2.5-r21", "MIT")],
    }
    monkeypatch.setattr(check_image_licences, "sbom",
                        lambda image, syft=None: {"components": sboms[image]})

    added = check_image_licences.added_components("image", "base")

    assert offending(added) == [("hadolint", "GPL-3.0"), ("busybox", "GPL-2.0-only")]
    assert [c.get("purl") for c in added] == ["pkg:apk/alpine/hadolint@2.12.0-r0?arch=x86_64",
                                              None]
