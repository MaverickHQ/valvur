"""What each fetch checks, found by trying it (04, Requirements 2.6, 2.9 and 9; seams S4
and S13).

A source is altered four ways and each dataset is fetched from it: a file changed at the
same length, cut under the floor, cut but still over it, and put out of order. What the
code refuses is a check it makes; what it accepts is a check it does not make. These
tests record that for the registry and for a static mirror, on the unchanged code, and
the words a fetch record carries are held to the same results.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from sources import FLOOR, REPOSITORY, Runner, empty_cache, standing

from valvur import cache, datasets, fetching, name_index, oci, osv_offline, settings, updating
from valvur.invocation import ScannerOutput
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


# ------------------------------- the words a fetch record carries (Requirements 2.6, 2.9)

#: OSV-Scanner on the `offline` Profile, which is what makes a scan fetch OSV's databases.
OSV = SimpleNamespace(name="osv-scanner", network=False)


@pytest.fixture
def project(tmp_path) -> Path:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {}}\n')
    return workspace


def _records(project: Path) -> dict[str, list[str]]:
    """What a scan fetches now, and the checks each record says its fetch made."""
    fetched, unfetched = fetching.ensure_data(Runner([]), None, workspace=project,
                                              adapters=[OSV])
    assert unfetched == {}
    for record in fetched:
        # Each word is one of the table's, once, in the table's order.
        assert record["checked"] == [w for w in datasets.CHECKS if w in record["checked"]]
    return {record["what"]: record["checked"] for record in fetched}


def test_every_fetch_record_carries_the_checks_its_fetch_made(sources, project):
    assert datasets.CHECKS == ("signature", "digests", "count", "order", "format", "tls",
                               "puller", "runtime")

    # Every source here is on loopback without TLS, and no program verifies signatures:
    # the words are the checks the tests above saw each path make, and no other.
    assert _records(project) == {
        "vulnerability database": ["tls", "puller"],
        "package-name index": ["digests", "count", "order", "format"],
        "malicious list": ["digests", "order", "format"],
        "KEV catalog": ["format"],
        "EPSS scores": ["format"],
        "OSV database (npm)": [],
    }

    class WithoutTheImage(Runner):
        def image_present(self):
            return False

        def pull_size_mb(self):
            return 420

        def pull_image(self):
            return ScannerOutput("image", "", "", "", 0)

    # The image is not a dataset; its pull is the container runtime's, and says so.
    assert fetching.ensure_image(WithoutTheImage([]), None)["checked"] == ["runtime"]


def test_a_static_mirror_of_the_index_does_not_say_signature(sources, project, monkeypatch):
    monkeypatch.setenv("VALVUR_NAME_INDEX_URL", sources.mirror)

    records = _records(project)

    # The count for the index and the order for the list: what the mirror's tests saw.
    assert records["package-name index"] == ["count", "format"]
    assert records["malicious list"] == ["order", "format"]


def test_a_mirror_over_plain_http_does_not_say_tls(sources, project, monkeypatch):
    records = _records(project)

    assert [what for what, words in records.items() if "tls" in words] == [
        "vulnerability database"]              # Trivy's own pull, from the default source
    # The same fetch over `https://` says it: the word is read from the source's address.
    assert datasets.checked(["format"], source="https://mirror.internal/kev.json") == (
        "format", "tls")
    assert datasets.checked(["format"], source="http://mirror.internal/kev.json") == (
        "format",)
    # The database's, once the operator's switch lets Trivy go without TLS.
    monkeypatch.setenv("VALVUR_DB_REPOSITORY", "mirror.internal:5000/trivy-db:2")
    monkeypatch.setenv("VALVUR_DB_INSECURE", "1")
    assert _records(project) == {"vulnerability database": ["puller"]}


def test_without_the_verifying_program_no_record_says_signature(sources, project, tmp_path,
                                                                 monkeypatch):
    absent = _records(project)
    assert "signature" not in absent["package-name index"] + absent["malicious list"]

    verifying = tmp_path / "bin" / "cosign"
    verifying.parent.mkdir()
    verifying.write_text("#!/bin/sh\nexit 0\n")
    verifying.chmod(0o755)
    monkeypatch.setattr(oci.shutil, "which", lambda _: str(verifying))
    empty_cache(monkeypatch, tmp_path / "another-cache")
    present = _records(project)
    assert present["package-name index"] == ["signature", "digests", "count", "order", "format"]
    assert present["malicious list"] == ["signature", "digests", "order", "format"]


def test_a_copy_found_current_says_only_what_was_compared(sources, project):
    _records(project)                                   # everything is fetched once
    said: list[str] = []

    # The index and the list: the manifest and the metadata are read and compared, and
    # no file is fetched, so neither its order nor its count is checked again.
    assert sorted(_index()["checked"]) == ["digests", "format"]
    assert sorted(_malicious()["checked"]) == ["digests", "format"]
    # KEV: the host says the catalog has not changed, and sends nothing to check.
    sources.files.unchanged.add("/kev.json")
    made = updating.refresh_kev(said.append)
    assert made and list(made) == []
    assert said[-1].startswith("KEV is CISA's newest")


def test_osvs_records_gain_the_field_where_they_are_made(sources):
    assert osv_offline.fetch("npm")["checked"] == []            # over plain HTTP, no check

    # Where they are made: `osv_offline` is `infra`, and asks nothing of the modules
    # above it for the word.
    tree = ast.parse(Path(osv_offline.__file__).read_text(encoding="utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                for alias in node.names}
    assert not {"fetching", "updating"} & imported
    settings.reset()


# ------------------------------------ the guide says what is checked (Requirement 9.2)

GUIDE = Path(__file__).resolve().parents[1] / "docs" / "AIR-GAPPED.md"

#: The guide's rows, by what is fetched and from where, and the record each one is.
ROWS = {("the database", "a registry"): "vulnerability database",
        ("the index", "a registry"): "package-name index",
        ("the index", "a static mirror"): "package-name index",
        ("the malicious list", "a registry"): "malicious list",
        ("the malicious list", "a static mirror"): "malicious list",
        ("KEV", "`kev_url`"): "KEV catalog",
        ("EPSS", "`epss_url`"): "EPSS scores",
        ("OSV's databases", "`osv_url`"): "OSV database (npm)"}


def _named(cell: str) -> list[str]:
    return [word for word in re.findall(r"`(\w+)`", cell) if word in datasets.CHECKS]


def _guide() -> tuple[str, list[list[str]]]:
    """The guide as one line of text, and the rows of its table of checks."""
    text = GUIDE.read_text(encoding="utf-8")
    section = text.split("\n## What each fetch checks\n", 1)[1].split("\n## ", 1)[0]
    rows = [[cell.strip() for cell in line.strip().strip("|").split("|")]
            for line in section.splitlines()
            if line.startswith("| ") and not line.startswith("| what is fetched")]
    return " ".join(text.split()), rows


def test_the_guide_names_those_checks_and_no_other(sources, project, tmp_path, monkeypatch):
    text, rows = _guide()

    # The sentence on a static mirror: the two checks the tests above saw, and no digest.
    assert "verified by the digests" not in text
    assert ("A signature cannot travel with plain files, and a static mirror's files are "
            "compared with no digest.") in text
    assert ("Of a static mirror valvur checks two things: that no file of the index holds "
            "far fewer names than its registry is known to hold, and that each file of "
            "the malicious list is sorted.") in text
    assert ("A file altered in place is taken as served, and so is one shortened but "
            "still over that count") in text

    # The table: each row is what that fetch says when every check can be made. Measured
    # here with the verifying program present; `tls` is the one word loopback cannot
    # earn, and every fetch but the image's says it over a verified transport.
    verifying = tmp_path / "bin" / "cosign"
    verifying.parent.mkdir()
    verifying.write_text("#!/bin/sh\nexit 0\n")
    verifying.chmod(0o755)
    monkeypatch.setattr(oci.shutil, "which", lambda _: str(verifying))
    made = {"a registry": _records(project)}
    monkeypatch.setenv("VALVUR_NAME_INDEX_URL", sources.mirror)
    empty_cache(monkeypatch, tmp_path / "another-cache")
    made["a static mirror"] = _records(project)

    table = {(what, source.split(" (")[0]): _named(words) for what, source, words in rows
             if source}
    assert set(table) == {*ROWS, ("the image", "the container runtime")}
    for (what, source), record in ROWS.items():
        said = made.get(source, made["a registry"])[record]
        assert table[what, source] == [w for w in datasets.CHECKS if w in {*said, "tls"}], (
            what, source)
    assert table["the image", "the container runtime"] == ["runtime"]

    # The conditions, as rows of their own: the word each takes away, or leaves.
    conditions = [_named(words) for _, source, words in rows if not source]
    assert conditions == [["tls"], ["signature"],
                          ["digests", "format", "tls", "signature"], ["tls"]]
    assert all(len(row) == 3 for row in rows)
