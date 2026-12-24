"""Each dataset is described once: its place in the host cache and where its default
source is stated (04, Requirement 2.1; D83c; seam S15).

`cache.PLACES` names each dataset's place by its key, and the cache's own functions read
it. `datasets.ALL` names, for each, the machine setting whose default is its source.
Nothing here touches a real cache: whether the place is right on one is the listing's
test (`test_gate_cache.py`).
"""

from __future__ import annotations

import ast
from pathlib import Path

from valvur import cache, datasets, settings

SOURCE = Path(__file__).resolve().parent.parent / "src" / "valvur"
_ROOT, _TRIVY_DB, _NAME_INDEX = cache.root, cache.trivy_db, cache.name_index

#: Where 1.7.0 keeps each dataset under the cache's root.
PLACES = {"database": "trivy", "name_index": "names", "malicious": "names/malicious",
          "kev": "kev.json", "epss": "epss_scores.csv.gz", "osv": "osv"}
#: The setting whose default is each dataset's source when nothing names a mirror, and
#: that default.
SOURCES = {
    "database": ("db_repository", "mirror.gcr.io/aquasec/trivy-db:2"),
    "name_index": ("index_repository", "ghcr.io/maverickhq/valvur-index:latest"),
    "malicious": ("index_repository", "ghcr.io/maverickhq/valvur-index:latest"),
    "kev": ("kev_url", "https://www.cisa.gov/sites/default/files/feeds/"
                       "known_exploited_vulnerabilities.json"),
    "epss": ("epss_url", "https://epss.cyentia.com/epss_scores-current.csv.gz"),
    "osv": ("osv_url", "https://osv-vulnerabilities.storage.googleapis.com"),
}


def test_places_and_datasets_have_the_same_six_keys():
    assert list(cache.PLACES) == [dataset.key for dataset in datasets.ALL]
    assert len(cache.PLACES) == 6


def test_every_dataset_names_its_place_and_its_source(tmp_path, monkeypatch):
    from valvur import epss, osv_offline
    from valvur.name_index import malicious

    assert cache.PLACES == PLACES
    for dataset in datasets.ALL:
        assert dataset.place == PLACES[dataset.key]
        assert dataset.source == SOURCES[dataset.key][1]

    # The cache's own functions, and the modules that keep a dataset, read the table:
    # each points where 1.7.0 pointed.
    monkeypatch.setenv("VALVUR_CACHE", str(tmp_path))
    monkeypatch.setattr(cache, "root", _ROOT)
    monkeypatch.setattr(cache, "trivy_db", _TRIVY_DB)
    monkeypatch.setattr(cache, "name_index", _NAME_INDEX)
    root = tmp_path / "valvur"
    assert {key: cache.place(key) for key in PLACES} == {
        key: root / relative for key, relative in PLACES.items()}
    assert cache.trivy_db() == root / "trivy"
    assert cache.name_index() == root / "names"
    assert malicious.directory(cache.name_index()) == root / "names" / "malicious"
    assert cache.epss_path() == epss.path() == root / "epss_scores.csv.gz"
    assert osv_offline.path("npm") == root / "osv" / "osv-scalibr" / "npm" / "all.zip"
    [kev] = [entry for entry in cache.inventory() if entry.name == "kev"]
    assert kev.path == root / "kev.json"


def _strings(tree: ast.AST) -> list[str]:
    return [node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)]


def _joins_the_root_to_a_place(tree: ast.AST) -> list[int]:
    """The lines that spell a dataset's place after the cache's root: `root() / "trivy"`,
    or the same through a name the root was given."""
    def is_root(node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            node = node.func
        return (isinstance(node, ast.Name) and node.id == "root") or (
            isinstance(node, ast.Attribute) and node.attr == "root")

    return [node.lineno for node in ast.walk(tree)
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
            and is_root(node.left) and isinstance(node.right, ast.Constant)
            and node.right.value in PLACES.values()]


def test_no_default_source_is_written_twice():
    written: dict[str, list[str]] = {}
    joined: list[str] = []
    for path in sorted(SOURCE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        where = path.relative_to(SOURCE).as_posix()
        for value in _strings(tree):
            written.setdefault(value, []).append(where)
        joined += [f"{where}:{line}" for line in _joins_the_root_to_a_place(tree)]

    for dataset in datasets.ALL:
        stated_by, source = SOURCES[dataset.key]
        # The row names the setting, and reads the source from that setting's default.
        assert dataset.stated_by == stated_by, dataset.key
        assert dataset.source == settings.default(stated_by)
        assert written[source] == ["settings.py"], dataset.key
    # For the index and the malicious list the source is the repository's setting. The
    # mirror's, which the row also names, has no default to be a source.
    for dataset in (datasets.NAME_INDEX, datasets.MALICIOUS):
        assert (dataset.setting, dataset.stated_by) == ("name_index_url", "index_repository")
        assert settings.default(dataset.setting) == ""
    # The same for a place: no module spells one after the cache's root; each asks
    # `cache.place`, or one of the cache's functions that do.
    assert joined == []
