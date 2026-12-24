"""Machine settings: what this machine decides (D11, R6.7).

Two files. Project policy is `.security-scan.toml`, committed with the project:
suppressions and `[scan] exclude`. Machine settings are
`$XDG_CONFIG_HOME/valvur/config.toml`, by default `~/.config/valvur/config.toml`:
the image, the cache, the runtime, fetching, the mirrors, how many Scanners at
once. Environment variables remain as overrides for the image, the cache, the
runtime, debugging, fetching and the mirrors, where a CI job or a one-off command
needs them; the others are retired to the file, still work through 1.x, and
say so once.

`fetch` is ADR-0025's (R6.6): `never` turns every fetch a scan would make off, for
air-gapped use; anything else lets a scan fetch what is absent and refresh what is
stale, announced and recorded.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import NamedTuple

from . import toml_input

NEVER = "never"

class Setting(NamedTuple):
    """One machine setting: the key in the file, the variable that overrides it, what it
    falls back to, and what it does in one line. A default the machine works out (D83a)
    is None, and `default_note` says how in one line; the code that works it out stays
    where it is."""

    key: str
    variable: str
    default: str | None
    meaning: str
    default_note: str = ""
    retired: bool = False


#: Every machine setting, once (04, Requirement 1). `get` reads a value, `default` what
#: it falls back to; the guides' tables and `doctor --settings` are written from this.
SETTINGS: tuple[Setting, ...] = (
    Setting("image", "VALVUR_IMAGE", None,
            "The image a scan runs in, from any registry.",
            "`ghcr.io/maverickhq/valvur` at this version's tag"),
    Setting("cache", "VALVUR_CACHE", None,
            "The folder whose `valvur` folder is the host cache.",
            "`$XDG_CACHE_HOME`, or `~/.cache`"),
    Setting("runtime", "VALVUR_RUNTIME", None,
            "The container runtime, by name or by path.",
            "the first of `docker`, `podman` and `nerdctl` found"),
    Setting("debug", "VALVUR_DEBUG", "0",
            "`1` echoes every container command to stderr as it runs."),
    Setting("fetch", "VALVUR_FETCH", "auto",
            "`never` stops every fetch a scan would make on its own; `valvur update` still "
            "fetches."),
    # The mirrors (F10.5): where the database, the index, KEV, EPSS and OSV come from.
    Setting("db_repository", "VALVUR_DB_REPOSITORY", "mirror.gcr.io/aquasec/trivy-db:2",
            "The OCI repository Trivy fetches its database from."),
    Setting("db_insecure", "VALVUR_DB_INSECURE", "0",
            "`1` allows plain HTTP, or a certificate the container does not trust, there."),
    Setting("index_repository", "VALVUR_INDEX_REPOSITORY",
            "ghcr.io/maverickhq/valvur-index:latest",
            "The OCI repository the package-name index and the malicious list are pulled from."),
    Setting("index_insecure", "VALVUR_INDEX_INSECURE", "0",
            "`1` allows plain HTTP, or an untrusted certificate, for that repository."),
    Setting("name_index_url", "VALVUR_NAME_INDEX_URL", None,
            "A URL the index's and the malicious list's files are served under; it wins over "
            "the repository.",
            "not set: the repository is the source"),
    Setting("kev_url", "VALVUR_KEV_URL",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "A URL for the CISA KEV catalog's JSON."),
    Setting("epss_url", "VALVUR_EPSS_URL", "https://epss.cyentia.com/epss_scores-current.csv.gz",
            "A URL for FIRST's daily EPSS file, served verbatim."),
    Setting("osv_url", "VALVUR_OSV_URL", "https://osv-vulnerabilities.storage.googleapis.com",
            "A URL under which OSV's databases are served as `<ecosystem>/all.zip`."),
    # Retired to the file by D11: the variables still work in this release, and say so.
    Setting("jobs", "VALVUR_JOBS", None,
            "How many Scanners run at once.",
            "every Scanner of the scan at once", retired=True),
    Setting("container_network", "VALVUR_CONTAINER_NETWORK", None,
            "The container network the update container joins; never a scan container's.",
            "none: the runtime's default network", retired=True),
    Setting("selinux_relabel", "VALVUR_SELINUX_RELABEL", "0",
            "Does nothing since the source is never mounted; kept so a file that sets it "
            "still reads.", retired=True),
)
_ROWS = {row.key: row for row in SETTINGS}

#: Each setting, and the variable that overrides it: a view of the table (D83b).
ENVIRONMENT: dict[str, str] = {row.key: row.variable for row in SETTINGS}
RETIRED = frozenset(row.key for row in SETTINGS if row.retired)
FETCH_ENV = ENVIRONMENT["fetch"]

_read: tuple[Path, float, dict, str] | None = None
_warned: set[str] = set()


def path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "valvur" / "config.toml"


def _file() -> tuple[dict, str]:
    """The file's settings, and a sentence when it could not be read; read again
    only when it changes."""
    import tomllib

    global _read
    where = path()
    try:
        mtime = where.stat().st_mtime
    except OSError:
        return {}, ""
    if _read is not None and _read[0] == where and _read[1] == mtime:
        return _read[2], _read[3]
    try:
        values, problem = toml_input.loads(where.read_text(encoding="utf-8")), ""
    except (OSError, tomllib.TOMLDecodeError) as exc:
        values, problem = {}, f"{where} cannot be read ({exc}); its settings are not applied"
    _read = (where, mtime, values, problem)
    return values, problem


def get(key: str) -> str | None:
    """The setting's value: the variable if set, else the file, else None."""
    name = ENVIRONMENT[key]
    value = os.environ.get(name, "").strip()
    if value:
        if key in RETIRED and name not in _warned:
            _warned.add(name)
            print(f"valvur: {name} is retired; set `{key} = ...` in {path()} instead. "
                  "It still works in this release.", file=sys.stderr)
        return value
    found = _file()[0].get(key)
    return None if found is None or found == "" else str(found).strip()


def default(key: str) -> str:
    """What the setting falls back to when nothing sets it; empty where the machine
    works it out, and the row's `default_note` says how."""
    return _ROWS[key].default or ""


def describe() -> list[tuple[str, str, str, str]]:
    """Every setting for a reader: key, variable, its default or how the default is
    found, and what it does."""
    return [(row.key, row.variable,
             row.default if row.default is not None else row.default_note, row.meaning)
            for row in SETTINGS]


def source(key: str) -> str:
    """Where `get(key)` came from: the variable's name, the file's path, or default."""
    if os.environ.get(ENVIRONMENT[key], "").strip():
        return ENVIRONMENT[key]
    return str(path()) if _file()[0].get(key) not in (None, "") else "default"


def effective(all: bool = False) -> list[tuple[str, str, str]]:
    """Every setting that is set: key, value, and where it came from. With `all`, the
    others too, each with its default, or the line on how the machine finds it, and
    `default` as where it came from."""
    listed = []
    for row in SETTINGS:
        value = _quiet(row.key)
        if value is not None:
            listed.append((row.key, value, source(row.key)))
        elif all:
            listed.append((row.key, row.default if row.default is not None
                           else row.default_note, "default"))
    return listed


def _quiet(key: str) -> str | None:
    """`get`, without the retirement notice: for reporting, not for use."""
    value = os.environ.get(ENVIRONMENT[key], "").strip()
    if value:
        return value
    found = _file()[0].get(key)
    return None if found in (None, "") else str(found).strip()


def problem() -> str:
    """Why the file's settings are not applied, or empty."""
    return _file()[1]


def fetch() -> str:
    """`never`, or `auto`."""
    return NEVER if (get("fetch") or default("fetch")).lower() == NEVER else default("fetch")


def reset() -> None:
    """Test seam: forget the file read and the notices given."""
    global _read
    _read = None
    _warned.clear()
