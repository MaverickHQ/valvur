"""Every machine setting is described once (04, Requirement 1).

The first two tests pin 1.7.0: with nothing set, each of the 16 settings falls back to
what its call site used in that release, written out here from those call sites; and a
retired variable still takes effect and warns once. The rest hold the table that now
states each default and what the setting does.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from valvur import cache as _cache
from valvur import settings

#: The cache's own function, taken before the suite puts a temporary folder in its place.
_CACHE_ROOT = _cache.root
REPO = Path(__file__).resolve().parent.parent
SOURCE = REPO / "src" / "valvur"

#: The 16, as 1.7.0 named them.
KEYS = ("image", "cache", "runtime", "debug", "fetch", "db_repository", "db_insecure",
        "index_repository", "index_insecure", "name_index_url", "kev_url", "epss_url",
        "osv_url", "jobs", "container_network", "selinux_relabel")


@pytest.fixture
def nothing_set(tmp_path, monkeypatch) -> Path:
    """No variable and no file: every setting is at its default."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    for name in settings.ENVIRONMENT.values():
        monkeypatch.delenv(name, raising=False)
    settings.reset()
    yield tmp_path
    settings.reset()


def test_each_setting_falls_back_to_what_1_7_0_used(nothing_set, monkeypatch, capsys):
    from valvur import api, doctor, egress, enrichment, epss, osv_offline, runner
    from valvur import version as _version
    from valvur.adapters import trivy
    from valvur.name_index import published

    assert tuple(settings.ENVIRONMENT) == KEYS

    # image: this version's, from the project's own registry.
    assert doctor._image_reference() == f"ghcr.io/maverickhq/valvur:{_version.__version__}"
    # cache: `valvur` under XDG's folder, or under ~/.cache.
    assert _CACHE_ROOT() == Path.home() / ".cache" / "valvur"
    monkeypatch.setenv("XDG_CACHE_HOME", str(nothing_set / "xdg-cache"))
    assert _CACHE_ROOT() == nothing_set / "xdg-cache" / "valvur"
    # runtime: the first of docker, podman and nerdctl found.
    found = nothing_set / "bin"
    found.mkdir()
    for name in ("podman", "docker"):
        (found / name).write_text("#!/bin/sh\n")
        (found / name).chmod(0o755)
    monkeypatch.setenv("PATH", str(found))
    assert runner.detect_runtime() == str(found / "docker")
    # debug: off, so a container command is not echoed.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0))
    runner.ContainerRunner(runtime="docker")._launch(["docker", "version"])
    assert capsys.readouterr().err == ""
    # fetch: a scan fetches what is absent and refreshes what is stale.
    assert settings.fetch() == "auto"
    # db_repository: none handed to Trivy; the one asked for sizes and recorded is Google's
    # mirror of Aqua's.
    assert egress.db_repository() is None
    assert egress.DEFAULT_DB_REPOSITORY == "mirror.gcr.io/aquasec/trivy-db:2"
    assert runner.DEFAULT_DB_REPOSITORY == "mirror.gcr.io/aquasec/trivy-db:2"
    assert egress.Egress(network=True).container_flags() == []
    # db_insecure: off, also once a mirror is named.
    monkeypatch.setenv("VALVUR_DB_REPOSITORY", "mirror.internal/trivy-db:2")
    assert trivy.db_flags() == ["--db-repository", "mirror.internal/trivy-db:2"]
    monkeypatch.delenv("VALVUR_DB_REPOSITORY")
    assert trivy.db_flags() == []
    # index_repository and index_insecure: the project's own, over TLS.
    assert published.repository() == "ghcr.io/maverickhq/valvur-index:latest"
    asked = {}
    monkeypatch.setattr(published.oci, "image_size",
                        lambda repository, insecure: asked.update(r=repository, i=insecure))
    # name_index_url: none, so the registry is the source and is asked for the size.
    published.published_size_mb()
    assert asked == {"r": "ghcr.io/maverickhq/valvur-index:latest", "i": False}
    assert settings.get("name_index_url") is None
    # kev_url, epss_url, osv_url: the primary sources.
    assert enrichment.KEV_URL == ("https://www.cisa.gov/sites/default/files/feeds/"
                                  "known_exploited_vulnerabilities.json")
    assert epss.URL == "https://epss.cyentia.com/epss_scores-current.csv.gz"
    assert osv_offline.base_url() == "https://osv-vulnerabilities.storage.googleapis.com"
    # jobs: none named, so the Scan Container works its own width out.
    assert api._jobs_from_environment() is None
    # container_network: none, so the update container joins the runtime's default.
    assert not any(f.startswith("--network=") for f in egress.Egress(network=True)
                   .container_flags())
    # selinux_relabel: off.
    assert settings.get("selinux_relabel") is None


@pytest.mark.parametrize(("name", "key", "value"), [
    ("VALVUR_JOBS", "jobs", "3"),
    ("VALVUR_CONTAINER_NETWORK", "container_network", "proxy"),
    ("VALVUR_SELINUX_RELABEL", "selinux_relabel", "1"),
])
def test_a_retired_variable_still_works_and_warns_once(nothing_set, monkeypatch, capsys,
                                                       name, key, value):
    monkeypatch.setenv(name, value)

    assert [settings.get(key), settings.get(key)] == [value, value]

    assert capsys.readouterr().err == (
        f"valvur: {name} is retired; set `{key} = ...` in {settings.path()} instead. "
        "It still works in this release.\n")
    assert settings.RETIRED == {"jobs", "container_network", "selinux_relabel"}
