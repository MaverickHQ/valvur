"""What each fetch checks, found by trying it (04, Requirements 2.6, 2.9 and 9; seams S4
and S13).

A source is altered four ways and each dataset is fetched from it: a file changed at the
same length, cut under the floor, cut but still over it, and put out of order. What the
code refuses is a check it makes; what it accepts is a check it does not make. These
tests record that for the registry and for a static mirror, on the unchanged code, and
the words a fetch record carries are held to the same results.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sources import FLOOR, REPOSITORY, empty_cache, standing

from valvur import cache, name_index, oci, osv_offline, updating
from valvur.name_index import malicious

assert FLOOR == 2      # the cuts below are written for a floor of two names

SAME_LENGTH = b"aaa\nbbb\nccd\n"        # the published file is aaa, bbb, ccc
UNDER_THE_FLOOR = b"aaa\n"
STILL_OVER_IT = b"aaa\nbbb\n"
OUT_OF_ORDER = b"bbb\naaa\nccc\n"


@pytest.fixture
def sources(tmp_path, monkeypatch):
    with standing(tmp_path, monkeypatch) as published:
        empty_cache(monkeypatch, tmp_path / "cache")
        yield published


def _index() -> dict:
    return name_index.build.refresh(cache.name_index(), fallback=False)


def _malicious() -> dict:
    return malicious.refresh(cache.name_index(), fallback=False)


def _outcome(fetch) -> str:
    """`accepted`, or why the fetch was refused."""
    try:
        fetch()
    except name_index.IndexUnavailable as exc:
        return f"refused: {exc}"
    return "accepted"


def _serve(sources, file: str, body: bytes, *, listed: bool = False) -> None:
    """Put `body` in place of one of the published files, and publish again."""
    folder = sources.index / "malicious" if listed else sources.index
    (folder / file).write_bytes(body)
    sources.publish()


# ------------------------------------------------- a static mirror (Requirement 9)


def test_what_a_static_mirror_of_the_index_is_checked_for(sources, monkeypatch):
    monkeypatch.setenv("VALVUR_NAME_INDEX_URL", sources.mirror)
    held = cache.name_index() / "pypi.txt"

    # Altered at the same length: taken. Nothing compares the file with a digest.
    _serve(sources, "pypi.txt", SAME_LENGTH)
    assert _outcome(_index) == "accepted"
    assert held.read_bytes() == SAME_LENGTH
    # Cut to under the floor: refused, by the count.
    _serve(sources, "pypi.txt", UNDER_THE_FLOOR)
    assert _outcome(_index) == (
        "refused: pip: the mirror served 1 names, far fewer than the 2 the registry is "
        "known to hold. Refusing to write a truncated index — it would report real "
        "packages as hallucinated.")
    assert held.read_bytes() == SAME_LENGTH                  # and the copy held is kept
    # Cut but still over it: taken. A name the mirror dropped reads as nonexistent.
    _serve(sources, "pypi.txt", STILL_OVER_IT)
    assert _outcome(_index) == "accepted"
    assert held.read_bytes() == STILL_OVER_IT
    # Out of order: taken, and written sorted. Order is imposed here, not checked.
    _serve(sources, "pypi.txt", OUT_OF_ORDER)
    assert _outcome(_index) == "accepted"
    assert held.read_bytes() == b"aaa\nbbb\nccc\n"


def test_what_a_static_mirror_of_the_malicious_list_is_checked_for(sources, monkeypatch):
    monkeypatch.setenv("VALVUR_NAME_INDEX_URL", sources.mirror)
    held = cache.name_index() / "malicious" / "pypi.txt"

    # Altered at the same length: taken.
    _serve(sources, "pypi.txt", SAME_LENGTH, listed=True)
    assert _outcome(_malicious) == "accepted"
    assert held.read_bytes() == SAME_LENGTH
    # Cut, to one name or to two: taken. The list has no floor.
    _serve(sources, "pypi.txt", UNDER_THE_FLOOR, listed=True)
    assert _outcome(_malicious) == "accepted"
    _serve(sources, "pypi.txt", STILL_OVER_IT, listed=True)
    assert _outcome(_malicious) == "accepted"
    assert held.read_bytes() == STILL_OVER_IT
    # Out of order: refused, by the order, and the copy held is kept.
    _serve(sources, "pypi.txt", OUT_OF_ORDER, listed=True)
    assert _outcome(_malicious) == (
        f"refused: {sources.mirror}/malicious/pypi.txt is not a sorted list; refusing it")
    assert held.read_bytes() == STILL_OVER_IT


# ------------------------------------------------------------------ the registry


def _altered_on_the_wire(sources, file: str, body: bytes, *, listed: bool = False) -> None:
    """Serve other bytes for one layer while the manifest still names the real digest:
    a registry, or the wire, that lies."""
    import gzip
    import hashlib

    folder = sources.index / "malicious" if listed else sources.index
    real = gzip.compress((folder / file).read_bytes(), mtime=0)
    sources.registry.tamper["sha256:" + hashlib.sha256(real).hexdigest()] = gzip.compress(
        body, mtime=0)


def test_what_the_registry_copy_of_the_index_is_checked_for(sources):
    # Altered on the way: refused, by the layer's digest.
    _altered_on_the_wire(sources, "pypi.txt", SAME_LENGTH)
    refusal = _outcome(_index)
    assert "blob named sha256:" in refusal and " hashed to sha256:" in refusal
    sources.registry.tamper.clear()
    # Cut to under the floor: refused, by the count.
    _serve(sources, "pypi.txt", UNDER_THE_FLOOR)
    assert _outcome(_index).startswith("refused: pip: the published index holds 1 names")
    # Out of order: refused, by the order.
    _serve(sources, "pypi.txt", OUT_OF_ORDER)
    assert _outcome(_index) == ("refused: pip: the published file is not a sorted list at "
                                "line 2; refusing it")
    # Not an index at all: refused, by its type.
    _serve(sources, "pypi.txt", b"aaa\nbbb\nccc\n")
    sources.registry.push_index(REPOSITORY, "latest", sources.index,
                                artifact_type="application/vnd.example.other")
    assert "is not a valvur name index" in _outcome(_index)
    # As published: taken.
    sources.publish()
    assert _outcome(_index) == "accepted"


def test_what_the_registry_copy_of_the_malicious_list_is_checked_for(sources):
    _altered_on_the_wire(sources, "pypi.txt", SAME_LENGTH, listed=True)
    # Altered on the way: refused, by the layer's digest.
    refusal = _outcome(_malicious)
    assert "blob named sha256:" in refusal and " hashed to sha256:" in refusal
    sources.registry.tamper.clear()
    # Out of order: refused.
    _serve(sources, "pypi.txt", OUT_OF_ORDER, listed=True)
    assert _outcome(_malicious) == ("refused: pip: the published file is not a sorted list "
                                    "at line 2; refusing it")
    # Cut to one name: taken. The list has no floor.
    _serve(sources, "pypi.txt", UNDER_THE_FLOOR, listed=True)
    assert _outcome(_malicious) == "accepted"
    assert (cache.name_index() / "malicious" / "pypi.txt").read_bytes() == UNDER_THE_FLOOR


def test_a_signature_is_checked_only_where_the_verifying_program_is(sources, tmp_path,
                                                                    monkeypatch):
    """The program is a boundary, faked both ways on one machine: absent, the pull goes
    on and says so; present and refusing, nothing is written."""
    assert _index()["ecosystems"]["pip"]["published"]["signature"].startswith(
        "not verified: cosign is not installed")

    refusing = tmp_path / "bin" / "cosign"
    refusing.parent.mkdir()
    refusing.write_text("#!/bin/sh\necho 'Error: no matching signatures' >&2\nexit 1\n")
    refusing.chmod(0o755)
    monkeypatch.setattr(oci.shutil, "which", lambda _: str(refusing))
    empty_cache(monkeypatch, tmp_path / "another-cache")
    with pytest.raises(oci.SignatureInvalid):
        _index()
    assert not (cache.name_index() / "pypi.txt").exists()

    refusing.write_text("#!/bin/sh\nexit 0\n")
    assert _index()["ecosystems"]["pip"]["published"]["signature"] == "verified"


# ---------------------------------------------------------- the three plain files


def test_what_the_files_over_http_are_checked_for(sources):
    said: list[str] = []

    # KEV: what is not JSON is not taken.
    sources.files.files["/kev.json"] = b"<html>not the catalog</html>"
    assert updating.refresh_kev(said.append) is False
    assert said[-1].startswith("KEV refresh skipped (")
    # EPSS: what is not the gzip of the scores is not taken.
    sources.files.files["/epss_scores-current.csv.gz"] = b"not a gzip"
    assert updating.refresh_epss(said.append) is False
    assert said[-1].startswith("EPSS refresh skipped (not a gzip of EPSS scores")
    # OSV: whatever arrives is kept. OSV-Scanner reads it later, in the Scan Container.
    sources.files.files["/osv/npm/all.zip"] = b"not a zip"
    assert osv_offline.fetch("npm")["what"] == "OSV database (npm)"
    assert Path(osv_offline.path("npm")).read_bytes() == b"not a zip"
