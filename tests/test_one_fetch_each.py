"""Each dataset is fetched by one function, which a scan and `valvur update` both reach
(04, Requirement 2; D83d).

These tests pin 1.7.0 before the dataset table is touched. A scan (`ensure_data`) and
`valvur update` (`updating.run`) keep their own order, locks and early return, and each
difference between them is held here by name. Where a test replaces a dataset's fetch
function with a recorder, it is the orchestration that is under test; where it uses
`sources.Sources`, the real fetch code runs against a registry and a file server on
loopback, with the container runtime's side faked.
"""

from __future__ import annotations

import contextlib
import dataclasses
import inspect
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import conftest
import pytest
from sources import REPOSITORY, Runner, Sources

from valvur import (
    cache,
    datasets,
    fetching,
    locking,
    name_index,
    oci,
    osv_offline,
    settings,
    updating,
)

SIX = ["database", "name_index", "malicious", "kev", "epss", "osv"]
#: OSV-Scanner on the `offline` Profile, which is what makes a scan fetch OSV's databases.
OSV = SimpleNamespace(name="osv-scanner", network=False)
#: `build.refresh`'s own default, read before any test replaces the function.
FALLS_BACK_BY_DEFAULT = inspect.signature(name_index.build.refresh).parameters["fallback"].default


# ------------------------------------------------------------------ fixtures


@pytest.fixture
def project(tmp_path) -> Path:
    """A Workspace whose lockfile asks for one of OSV's databases."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {}}\n')
    return workspace


def _aged(monkeypatch, age: float | None, **others: float | None) -> None:
    """Every dataset at `age` days (None: absent), but those named in `others`."""
    table = []
    for dataset in datasets.ALL:
        days = others.get(dataset.key, age)
        aged = dataclasses.replace(dataset, reader=lambda _, days=days: days)
        monkeypatch.setattr(datasets, dataset.key.upper(), aged)
        table.append(aged)
    monkeypatch.setattr(datasets, "ALL", tuple(table))


@pytest.fixture
def recorded(monkeypatch):
    """Each dataset's fetch function replaced by a recorder. `calls` holds what was
    reached, in order, as (dataset, the arguments that choose how); the cache lock's
    taking and release are in it too, as `lock` and `unlock`."""
    calls: list[tuple[str, dict] | str] = []

    def record(key: str, answer, **kept):
        calls.append((key, kept))
        return answer

    monkeypatch.setattr(name_index.build, "refresh", lambda directory, **kw: record(
        "name_index", {}, **{k: v for k, v in kw.items() if k != "progress"}))
    monkeypatch.setattr(name_index.published, "published_size_mb",
                        lambda: calls.append("name_index: size") or 40)
    monkeypatch.setattr(updating, "refresh_malicious",
                        lambda say, **kw: record("malicious", True, **kw))
    monkeypatch.setattr(updating, "refresh_kev", lambda say: record("kev", True))
    monkeypatch.setattr(updating, "refresh_epss", lambda say: record("epss", True))
    monkeypatch.setattr(osv_offline, "ensure",
                        lambda files, say, *, due: record("osv", ([], [])))
    held = locking.held

    @contextlib.contextmanager
    def recording_lock(*args, **kwargs):
        with held(*args, **kwargs):
            calls.append("lock")
            try:
                yield
            finally:
                calls.append("unlock")

    monkeypatch.setattr(locking, "held", recording_lock)
    return calls


class _Recording(Runner):
    """The runtime's side, written into the same list as the recorders."""

    def __init__(self, calls: list, **kwargs):
        super().__init__([], **kwargs)
        self.calls = calls

    def db_size_mb(self):
        self.calls.append("database: size")
        return 116

    def update_db(self):
        self.calls.append(("database", {}))
        return super().update_db()


def _reached(calls: list) -> list[str]:
    """The datasets whose fetch function was called, in order."""
    return [entry[0] for entry in calls if isinstance(entry, tuple)]


def _scan(calls: list, project: Path, **runner):
    return fetching.ensure_data(_Recording(calls, **runner), None, workspace=project,
                                adapters=[OSV])


def _update(calls: list, project: Path, said: list[str] | None = None, *,
            database_fails: bool = False, **flags):
    say = (said if said is not None else []).append
    return updating.run(say, _Recording(calls, database_fails=database_fails),
                        workspace=project, **flags)


# ------------------------------------------------- one function for each dataset


def test_a_scan_and_an_update_reach_the_same_function_for_each_dataset(recorded, project,
                                                                       monkeypatch):
    _aged(monkeypatch, None)

    _scan(recorded, project)
    by_scan = _reached(recorded)
    recorded.clear()
    _update(recorded, project)
    by_update = _reached(recorded)

    # Six recorders, one per dataset: each was called once by the scan and once by
    # `update`, so neither has a fetch of its own.
    assert sorted(by_scan) == sorted(SIX)
    assert sorted(by_update) == sorted(SIX)


# ------------------------------------------ the differences 1.7.0 has, each by name


def test_the_two_fetch_in_their_own_order(recorded, project, monkeypatch):
    _aged(monkeypatch, None)

    _scan(recorded, project)
    assert _reached(recorded) == ["database", "name_index", "malicious", "kev", "epss", "osv"]
    recorded.clear()
    _update(recorded, project)
    assert _reached(recorded) == ["database", "kev", "epss", "name_index", "malicious", "osv"]


def test_update_builds_the_index_when_asked_or_unreachable_and_a_scan_never_does(
        recorded, project, monkeypatch):
    _aged(monkeypatch, None)

    _scan(recorded, project)
    # A scan pulls what is published and never walks the registries: `fallback=False`
    # for the index, and neither `build` nor `fallback` for the malicious list.
    assert ("name_index", {"fallback": False}) in recorded
    assert ("malicious", {}) in recorded
    recorded.clear()

    _update(recorded, project)
    # `update` leaves `fallback` at its default, which walks the registries when the
    # published copy cannot be reached, and builds the malicious list in the same case.
    assert FALLS_BACK_BY_DEFAULT is True
    assert ("name_index", {"published": True}) in recorded
    assert ("malicious", {"build": False, "fallback": True}) in recorded
    recorded.clear()

    _update(recorded, project, build_index=True)
    assert ("name_index", {"published": False}) in recorded
    assert ("malicious", {"build": True, "fallback": True}) in recorded


def test_a_refused_signature_stops_a_scan_and_is_reported_by_update(recorded, project,
                                                                    monkeypatch):
    _aged(monkeypatch, None)

    def refused(directory, **kwargs):
        recorded.append(("name_index", {}))
        raise oci.SignatureInvalid("the signature does not verify")

    monkeypatch.setattr(name_index.build, "refresh", refused)

    with pytest.raises(oci.SignatureInvalid):
        _scan(recorded, project)
    assert _reached(recorded) == ["database", "name_index"]        # and nothing after it
    recorded.clear()

    said: list[str] = []
    updated = _update(recorded, project, said)
    assert updated.ok is False
    assert "Name index refresh REFUSED: the signature does not verify" in said
    assert "package-name index" not in updated.fetched
    # `update` says so and goes on to OSV's databases; the malicious list, which is
    # fetched under the index's lock after it, is not reached.
    assert _reached(recorded) == ["database", "kev", "epss", "name_index", "osv"]


def test_update_reports_a_refused_malicious_signature_and_ends_not_ok(recorded, project,
                                                                      monkeypatch):
    """With that list alone due, `update` takes its other branch, which let the refusal
    out as a traceback (04, Requirement 2.8). It is reported as the index's is."""
    _aged(monkeypatch, 1.0, malicious=9.0)

    def refused(say, **kwargs):
        recorded.append(("malicious", {}))
        raise oci.SignatureInvalid("the signature does not verify")

    monkeypatch.setattr(updating, "refresh_malicious", refused)
    said: list[str] = []

    updated = _update(recorded, project, said, if_stale=True)

    assert updated.ok is False
    assert updated.fetched == []
    assert said == ["Malicious list refresh REFUSED: the signature does not verify",
                    "To build the list from its source directly instead: "
                    "valvur update --build-index"]
    assert _reached(recorded) == ["malicious", "osv"]       # and it goes on, as after the index


def test_a_scan_asks_for_sizes_first_and_update_does_not(recorded, project, monkeypatch):
    _aged(monkeypatch, None)

    _scan(recorded, project)
    assert recorded.index("database: size") < recorded.index(("database", {}))
    assert recorded.index("name_index: size") < recorded.index(("name_index", {"fallback": False}))
    recorded.clear()

    _update(recorded, project)
    assert "database: size" not in recorded and "name_index: size" not in recorded


def test_update_ends_when_the_database_fails_and_a_scan_goes_on(recorded, project, monkeypatch):
    _aged(monkeypatch, None)

    said: list[str] = []
    updated = _update(recorded, project, said, database_fails=True)
    assert updated.ok is False and updated.fetched == []
    assert _reached(recorded) == ["database"]
    assert "Update failed: no route to host" in said
    recorded.clear()

    fetched, unfetched = _scan(recorded, project, database_fails=True)
    assert _reached(recorded) == ["database", "name_index", "malicious", "kev", "epss", "osv"]
    assert unfetched == {
        "trivy": "the vulnerability database could not be fetched: no route to host"}
    assert "vulnerability database" not in [record["what"] for record in fetched]


def test_update_takes_one_lock_for_the_index_and_the_malicious_list(recorded, project,
                                                                    monkeypatch):
    _aged(monkeypatch, None)

    def between_locks(calls: list) -> list:
        return [entry if isinstance(entry, str) else entry[0] for entry in calls
                if entry in ("lock", "unlock") or (isinstance(entry, tuple) and entry[0] in (
                    "name_index", "malicious"))]

    _update(recorded, project)
    assert between_locks(recorded) == ["lock", "name_index", "malicious", "unlock"]
    recorded.clear()

    # A scan takes it for each, and lets go between them.
    _scan(recorded, project)
    assert between_locks(recorded) == ["lock", "name_index", "unlock",
                                       "lock", "malicious", "unlock"]
    recorded.clear()

    # The malicious list alone, as `--if-stale` finds it: its own lock.
    _aged(monkeypatch, 1.0, malicious=9.0)
    _update(recorded, project, if_stale=True)
    assert between_locks(recorded) == ["lock", "malicious", "unlock"]


@pytest.mark.parametrize(("case", "ages", "by_scan", "by_update", "by_update_if_stale"), [
    ("absent", {"age": None}, SIX, SIX, SIX),
    ("stale", {"age": 30.0}, SIX, SIX, SIX),
    ("one stale", {"age": 1.0, "kev": 9.0}, ["kev", "osv"], SIX, ["kev", "osv"]),
    ("current", {"age": 1.0}, ["osv"], SIX, ["osv"]),
])
def test_what_each_fetches_when_data_is_absent_stale_or_current(
        recorded, project, monkeypatch, case, ages, by_scan, by_update, by_update_if_stale):
    """`osv` is always reached with a project: its function decides for each of the
    project's ecosystems, which the next test holds."""
    _aged(monkeypatch, **ages)

    _scan(recorded, project)
    assert sorted(_reached(recorded)) == sorted(by_scan), case
    recorded.clear()
    _update(recorded, project)
    assert sorted(_reached(recorded)) == sorted(by_update), case
    recorded.clear()
    _update(recorded, project, if_stale=True)
    assert sorted(_reached(recorded)) == sorted(by_update_if_stale), case


def test_fetch_never_stops_a_scans_fetches_and_not_updates(recorded, project, monkeypatch):
    _aged(monkeypatch, None)
    monkeypatch.setenv("VALVUR_FETCH", "never")

    assert _scan(recorded, project) == ([], {})
    assert recorded == []

    _update(recorded, project)
    assert sorted(_reached(recorded)) == sorted(SIX)


# --------------------------------------- the real fetches, against loopback sources


@pytest.fixture
def sources(tmp_path, monkeypatch):
    """Everything published on loopback, the settings pointing at it, no settings file,
    no program to verify signatures, and floors a five-name index passes."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    for variable in settings.ENVIRONMENT.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(oci.shutil, "which", lambda _: None)
    monkeypatch.setattr(name_index.reader, "MINIMUM_NAMES",
                        dict.fromkeys(name_index.reader.FILES, 1))

    def loopback_only(request, *args, **kwargs):
        url = getattr(request, "full_url", request)
        assert urllib.parse.urlsplit(url).hostname == "127.0.0.1", url
        return conftest.REAL_URLOPEN(request, *args, **kwargs)

    monkeypatch.setattr(urllib.request, "urlopen", loopback_only)
    with Sources(tmp_path) as published:
        for variable, value in published.environment().items():
            monkeypatch.setenv(variable, value)
        settings.reset()
        yield published
    settings.reset()


def _empty_cache(monkeypatch, root: Path) -> Path:
    """A host cache with nothing in it."""
    monkeypatch.setattr(cache, "root", lambda: root)
    monkeypatch.setattr(cache, "name_index", lambda: root / "names")
    monkeypatch.setattr(cache, "trivy_db", lambda: root / "trivy")
    return root


def test_a_scan_and_an_update_ask_the_same_source_the_same_thing(sources, project, tmp_path,
                                                                 monkeypatch):
    runtime: list[str] = []

    _empty_cache(monkeypatch, tmp_path / "cache-of-the-scan")
    fetching.ensure_data(Runner(runtime), None, workspace=project, adapters=[OSV])
    by_scan = {**sources.asked(), "runtime": list(runtime)}
    runtime.clear()

    _empty_cache(monkeypatch, tmp_path / "cache-of-the-update")
    updated = updating.run(lambda _: None, Runner(runtime), workspace=project)
    by_update = {**sources.asked(), "runtime": list(runtime)}

    assert updated.ok, updated
    # The files: the same three requests, in each caller's own order.
    assert sorted(by_scan["files"]) == sorted(by_update["files"]) == [
        "GET /epss_scores-current.csv.gz", "GET /kev.json", "GET /osv/npm/all.zip"]
    # The registry: `update` asks for the index's manifest, its metadata and its five
    # files, then the same of the malicious list. A scan asks exactly that, after one
    # more request for the index's manifest, which is how it learns the size it announces.
    size = f"GET /v2/{REPOSITORY}/manifests/latest"
    assert by_scan["registry"][0] == size
    assert by_scan["registry"][1:] == by_update["registry"]
    assert by_update["registry"].count(size) == 1
    assert len(by_update["registry"]) == 14
    # The runtime: both have Trivy fetch its database once; only a scan asks its size.
    assert by_scan["runtime"] == ["database: size", "database: fetch"]
    assert by_update["runtime"] == ["database: fetch"]


def test_each_fetch_record_has_the_fields_1_7_0_writes(sources, project, tmp_path, monkeypatch):
    (project / "requirements.txt").write_text("requests==2.32.0\n")
    sources.files.files["/osv/PyPI/all.zip"] = b"PK\x03\x04 another zip"
    _empty_cache(monkeypatch, tmp_path / "cache")

    fetched, unfetched = fetching.ensure_data(Runner([]), None, workspace=project,
                                              adapters=[OSV])

    assert unfetched == {}
    host = sources.registry.host
    files = sources.files.url
    records = {record["what"]: record for record in fetched}
    assert list(records) == ["vulnerability database", "package-name index", "malicious list",
                             "KEV catalog", "EPSS scores", "OSV database (PyPI)",
                             "OSV database (npm)"]
    for record in fetched:
        assert isinstance(record.pop("seconds"), float)
    # No program to verify with on this machine, and the record says so.
    assert records["package-name index"].pop("signature").startswith(
        "not verified: cosign is not installed")
    assert records == {
        "vulnerability database": {"what": "vulnerability database", "size_mb": 116,
                                   "source": "mirror.gcr.io/aquasec/trivy-db:2"},
        "package-name index": {"what": "package-name index", "size_mb": 1,
                               "source": f"{host}/{REPOSITORY}:latest"},
        "malicious list": {"what": "malicious list", "size_mb": None,
                           "source": f"{host}/{REPOSITORY}:malicious"},
        "KEV catalog": {"what": "KEV catalog", "size_mb": None, "source": f"{files}/kev.json"},
        "EPSS scores": {"what": "EPSS scores", "size_mb": 1,
                        "source": f"{files}/epss_scores-current.csv.gz"},
        # OSV's, one for each ecosystem the project's lockfiles name.
        "OSV database (PyPI)": {"what": "OSV database (PyPI)", "size_mb": 1,
                                "source": f"{files}/osv/PyPI/all.zip"},
        "OSV database (npm)": {"what": "OSV database (npm)", "size_mb": 1,
                               "source": f"{files}/osv/npm/all.zip"},
    }


# ----------------------------------------------------- run.json, read back later


def test_whatever_reads_run_json_passes_over_a_field_it_does_not_know(tmp_path, monkeypatch,
                                                                      capsys):
    """A fetch record is about to gain a field. What reads `run.json` after the scan
    (`status`, `findings`, `gate`, the two MCP replies, `doctor --bundle`) answers the
    same with a field it has never seen, in a record and at the top."""
    import json

    from fixture_copy import copy_fixture

    from valvur import api, doctor, engine_host, operations, service
    from valvur.adapters import GitleaksAdapter
    from valvur.cli import main

    fixtures = Path(__file__).parent / "fixtures"
    monkeypatch.setattr(api, "DEFAULT_ADAPTERS", [GitleaksAdapter()])
    workspace = tmp_path / "ws"
    copy_fixture(fixtures / "clean-repo", workspace)
    service.run_scan(workspace, runner=engine_host.LocalRuntime(fixtures / "fake-tools"))

    def read_back() -> tuple[list, list]:
        """Every answer, and apart from them the fetch records two of them carry."""
        status = operations.status_of(workspace)[1]
        text, reply = operations.scan_status_reply({"workspace": str(workspace)})
        carried = [status.pop("network")["fetched"], reply.pop("network")["fetched"]]
        answers = [status, text, reply,
                   operations.findings_reply({"workspace": str(workspace)})]
        for command in ("status", "findings", "gate"):
            code = main([command, str(workspace)])
            answers.append((command, code, capsys.readouterr().out))
        folder = tmp_path / f"bundle-{len(list(tmp_path.iterdir()))}"
        answers.append(Path(doctor.bundle(workspace, [], folder)).is_file())
        return answers, carried

    before, carried = read_back()
    assert carried == [[], []]
    path = workspace / ".security-scan" / "run.json"
    record = json.loads(path.read_text())
    later = {"what": "KEV catalog", "source": "https://mirror.internal/kev.json",
             "size_mb": None, "seconds": 0.2, "checked": ["tls", "format"],
             "of_a_later_release": {"any": 1}}
    record["network"]["fetched"] = [later]
    record["of_a_later_release"] = ["anything"]
    path.write_text(json.dumps(record))

    after, carried = read_back()
    # Nothing answers differently, and the two status replies hand the record on whole.
    assert after == before
    assert carried == [[later], [later]]
