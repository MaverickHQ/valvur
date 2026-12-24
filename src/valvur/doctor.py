"""`valvur doctor` — every precondition a first run has failed on, named before a
scan, with the fix on the failing ones (task 23.3.1).

Each check here is a failure this project met for real, in the order a scan meets
them: an interpreter that cannot verify TLS (python.org's macOS build until *Install
Certificates.command* is run — found by the 0.2.0 first-run measurement, 23.1.1); no
runtime on PATH when Podman Desktop had put one at `/opt/podman/bin`; a daemon that
is not running, indistinguishable from a missing image to `image inspect`; the rc
shim looking for an image nobody had (22.G.1); a database never fetched; an index
built before Ruby was in it; an enforcing SELinux host denying every mount (20.1).

Read-only with respect to the Workspace and the cache, and it opens no socket unless
asked (`--network`). One line per check; `fail` means a scan would not complete
here, `warn` means it would but the result would be weaker, `info` is worth knowing.
The same report is an MCP tool, so an agent can run it *before* `scan`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import cache as _cache
from . import (
    compat,
    datasets,
    egress,
    exclusions,
    fileset,
    name_index,
    oci,
    owner,
    project_schema,
    selinux,
    skill,
    toml_input,
)
from . import runner as _runner
from . import settings as _settings
from .egress import DEFAULT_DB_REPOSITORY, db_repository
from .engine_host import in_image
from .enrichment import LocalProvider
from .mcp import clients as _clients
from .refusal import Refusal
from .results import RESULTS_DIR
from .selinux import RELABEL_ENV
from .tree_hash import IMAGE_DIGEST_FILE
from .version import __version__, default_image


@dataclass(frozen=True)
class Check:
    name: str
    level: str
    detail: str
    fix: str = ""


# --------------------------------------------------------------------- probes
#
# Everything that touches the machine is one of these small functions, so the
# report's logic is tested against a healthy machine with one thing broken at a
# time, and each probe is tested against the real thing once.


def _trusted_roots() -> int:
    """How many CA certificates this interpreter would verify TLS against. Zero on
    python.org's macOS builds until their certificate script has run — measured
    2026-09-13: 0 on 3.10 and 3.12 from python.org, 128 on every interpreter that
    could fetch anything."""
    import ssl

    try:
        return int(ssl.create_default_context().cert_store_stats()["x509_ca"])
    except (ssl.SSLError, KeyError, OSError):
        return 0


def _find_runtime() -> str:
    return _runner.detect_runtime()


def _runtime_version(runtime: str) -> str:
    import subprocess

    try:
        proc = subprocess.run([runtime, "--version"], capture_output=True, text=True,  # noqa: S603
                              timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    said = (proc.stdout or proc.stderr).strip()
    return said.splitlines()[0] if said else ""


def _runtime_running(runtime: str) -> tuple[bool, str]:
    """Whether the runtime can reach its daemon (or VM). `info` fails with the
    reason when it cannot; `image inspect` fails the same way as a missing image."""
    import subprocess

    try:
        proc = subprocess.run([runtime, "info"], capture_output=True, text=True,  # noqa: S603
                              timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode == 0:
        return True, ""
    said = proc.stderr.strip() or proc.stdout.strip()
    return False, said.splitlines()[-1][:200] if said else f"exit {proc.returncode}"


def _image_present(runtime: str, image: str) -> bool:
    import subprocess

    try:
        proc = subprocess.run([runtime, "image", "inspect", image],  # noqa: S603
                              capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def _image_label(runtime: str, image: str) -> str | None:
    return compat.image_version(runtime, image)


def _image_protocol(runtime: str, image: str) -> int | None:
    return compat.image_protocol(runtime, image)


def _image_starts(runtime: str, image: str) -> tuple[bool, str]:
    """Start the image once, with no network, to read the digest of the tree it was
    built from. The digest is information; that a container *started* is the
    measurement — the runtime, the image and this architecture, together."""
    import subprocess

    cmd = [runtime, "run", "--rm", *owner.labels(), *egress.NONE.container_flags(),
           "--entrypoint", "cat", image, IMAGE_DIGEST_FILE]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120,  # noqa: S603
                              check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode == 0:
        return True, proc.stdout.strip()
    if proc.returncode == 1:
        return True, ""                    # started; an image from before the digest
    detail = (proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}")
    return False, detail.splitlines()[-1][:200]


def _platform() -> str:
    import platform

    return platform.system()


def _selinux_enforcing() -> bool:
    return selinux.selinux_enforcing()


def _reachable(host: str, port: int = 443) -> bool:
    """A bounded TCP connect — what a fetch would do first. Only when asked."""
    import socket

    try:
        socket.create_connection((host, port), timeout=3.0).close()
    except OSError:
        return False
    return True


# --------------------------------------------------------------------- checks


def _image_reference() -> str:
    """The same expression `runner.IMAGE` is built from, read now rather than at
    import, so `VALVUR_IMAGE=… valvur doctor` checks what it names."""
    return _settings.get("image") or default_image()


def run(workspace: Path, *, network: bool = False,
        served: tuple[str, ...] | None = None) -> list[Check]:
    """Every check, in order. `served` is the tools of the MCP server answering,
    when `doctor` answers inside one; None at a terminal."""
    workspace = Path(workspace).resolve()
    fetch_due = not _cache.db_present() or not _cache.name_index_present()
    checks: list[Check] = []

    checks.append(_check_python(fetch_due))

    if in_image():
        # The image as a pipeline step (R8.1): a scan runs its engine here, and
        # there is no runtime to find and none to need.
        runtime, image_local = None, True
        checks.append(Check("runtime", "ok", "none needed: this is the image itself, "
                            "and a scan runs its engine here"))
        checks.append(Check("image", "ok", f"this image, valvur {__version__}"))
    else:
        runtime, runtime_check = _check_runtime()
        checks.append(runtime_check)
        image_check, image_local = _check_image(runtime)
        checks.append(image_check)
    if runtime is not None:
        checks.append(_check_orphans(runtime))
    checks.append(_check_database())
    checks.append(_check_index())
    checks.append(_check_kev())
    checks.append(_check_cache())
    checks.append(_check_settings())
    session = _check_session(workspace, served)
    if session is not None:
        checks.append(session)
    checks.append(_check_selinux(workspace))
    checks.append(_check_workspace(workspace))
    checks.append(_check_project_file(workspace))
    checks.append(_check_mcp(workspace))
    checks.append(_check_skill(workspace))
    checks.append(_check_network(network, fetch_due=fetch_due or not image_local))
    return checks


def _check_python(fetch_due: bool) -> Check:
    import sys

    roots = _trusted_roots()
    where = f"{sys.version.split()[0]} at {sys.executable}"
    if roots > 0:
        return Check("python", "ok", f"{where}: {roots} trusted roots")
    return Check(
        "python", "fail" if fetch_due else "warn",
        f"{where}: 0 trusted roots — this interpreter cannot verify any TLS certificate, "
        "so every fetch valvur makes from the host (the database, the index, KEV) fails "
        "with CERTIFICATE_VERIFY_FAILED" + (
            "; a fetch is due, so the first scan will" if fetch_due
            else "; the cache is filled, so a scan runs, but `valvur update` will not"),
        "python.org's macOS build ships no CA bundle: run "
        "'/Applications/Python 3.x/Install Certificates.command' once. Any other "
        "interpreter: point SSL_CERT_FILE at a CA bundle (with certifi installed, "
        "python -c 'import certifi; print(certifi.where())' prints one), or use a "
        "Python from Homebrew, uv or your distribution, which trust the system store.",
    )


def _check_runtime() -> tuple[str | None, Check]:
    """Returns the runtime's path when it is found and running, else None."""
    try:
        runtime = _find_runtime()
    except Exception as exc:  # NoContainerRuntime carries the install lines
        head, _, rest = str(exc).partition("\n")
        return None, Check("runtime", "fail", head or "no container runtime found",
                           rest.strip() or "install Docker or Podman")
    version = _runtime_version(runtime) or "version unknown"
    running, why = _runtime_running(runtime)
    if not running:
        return None, Check(
            "runtime", "fail", f"{version} at {runtime}, not running: {why}",
            "start it — Docker Desktop (or `open -a Docker`), `systemctl start docker`, "
            "or `podman machine start` — and run doctor again",
        )
    note = _runner.memory_ceiling_note(runtime)
    detail = f"{version} at {runtime}, running" + (f"; {note}" if note else "")
    memory, cpus = _runner.runtime_resources(runtime)
    if memory is not None:
        # One Scan Container runs every Scanner at once (ADR-0022); --jobs or the
        # `jobs` setting bounds how many, and the runtime's size is what to weigh.
        detail += (f"; {memory / 2**30:.1f} GiB, {cpus} CPUs — every Scanner runs at once "
                   "in one container (`jobs` in config.toml, or --jobs, to bound it)")
    return runtime, Check("runtime", "ok", detail)


def _check_image(runtime: str | None) -> tuple[Check, bool]:
    """Returns the check and whether the image is local."""
    image = _image_reference()
    if runtime is None:
        return Check("image", "skip", f"{image}: not checked without a runtime"), False
    if not _image_present(runtime, image):
        return Check(
            "image", "info", f"{image}: not local; the first scan pulls it and says so "
            "on the status line (about 250 MB compressed)",
        ), False
    declared = _image_label(runtime, image)
    protocol = _image_protocol(runtime, image)
    ours = __version__
    reason = compat.verdict(ours, declared, protocol)
    if reason is not None:
        return Check(
            "image", "fail",
            f"{image}: {reason} (F1.9) — a scan refuses the pair",
            f"update both: pip install -U valvur && {runtime} pull {image}; or pin the "
            f"image to the shim: VALVUR_IMAGE=ghcr.io/maverickhq/valvur:{ours}",
        ), True
    started, digest = _image_starts(runtime, image)
    if protocol is not None:
        label = (f"protocol {protocol}, version {declared}" if declared is not None
                 else f"protocol {protocol}")
    elif declared is not None:
        label = f"version {declared} matches the shim"
    else:
        label = "no version label (predates the F1.9 check)"
    if not started:
        return Check(
            "image", "fail", f"{image}: {label}; does not start: {digest}",
            f"{runtime} run --rm {image} true — the runtime's own error is the diagnosis; "
            "an 'exec format error' means the image is for another architecture",
        ), True
    # The tree, not the version (23.4.4): the one thing F1.9 cannot see.
    mine = compat.shim_inputs()
    if digest and mine and digest != mine:
        return Check(
            "image", "warn",
            f"{image}: {label}; starts; built from {digest[:8]}; this shim was built from "
            f"{mine[:8]} — same version, different code, the hole 0.1.0rc1 fell through",
            f"pull the image this version publishes ({runtime} pull {image}) or "
            "`pip install -U valvur`; a scan still runs, and says this in SUMMARY.md",
        ), True
    if digest and mine:
        built = f"; starts (built from {digest[:8]}, the tree this shim was built from)"
    elif digest:
        built = f"; starts (built from {digest[:8]})"
    else:
        built = "; starts"
    # What this shim is not using and nothing removes (28.3.7): the tags earlier
    # shims pulled. Named here; `valvur update --prune` removes them.
    superseded = _superseded_images(runtime)
    if superseded:
        tags = ", ".join(ref.rsplit(":", 1)[1] for ref in superseded)
        built += f"; superseded: {tags} (valvur update --prune)"
    return Check("image", "ok", f"{image}: {label}{built}"), True


def _superseded_images(runtime: str) -> list[str]:
    try:
        return _cache.superseded_images(_cache.local_images(runtime))
    except Exception:   # broad: a listing that fails names nothing, and says nothing
        return []


def _reap(runtime: str) -> list[str]:
    return owner.reap(runtime)


def _check_orphans(runtime: str) -> Check:
    """Containers a scan left when its process ended, removed (R3.6): what a
    server killed mid-scan leaves running, with nobody to read the result."""
    reaped = _reap(runtime)
    if not reaped:
        return Check("orphans", "ok", "no container left by an ended scan")
    return Check("orphans", "info", f"removed {len(reaped)} container(s) left by a scan "
                 f"whose process had ended: {', '.join(reaped)}")


def _check_database() -> Check:
    if not _cache.db_present():
        return Check("database", "info", "not present; the first scan fetches it and says "
                     f"so ({_cache.fetch_note('database')}, about 1.4 GB on disk)")

    age = datasets.DATABASE.age()
    if age is None:
        return Check("database", "warn", "present, but its age cannot be read; a scan "
                     "that finds nothing reads inconclusive", "valvur update")
    if datasets.DATABASE.stale(age):
        return Check(
            "database", "warn",
            f"{age:.1f} days old (threshold "
            f"{datasets.DATABASE.inconclusive_after_days:g}); a scan that "
            "finds nothing reads inconclusive",
            "valvur update — or `valvur update --if-stale` from a hook, which costs one "
            "file read when current",
        )
    on_disk = _cache.human_size(_cache._tree_size(_cache.trivy_db()))
    return Check("database", "ok",
                 f"{age:.1f} days old; {on_disk} on disk ({_cache.fetch_note('database')})")


def _check_index() -> Check:
    import json

    if not _cache.name_index_present():
        return Check("index", "info", "not present; the first scan fetches it and says so "
                     "(about 35MB, signed)")
    directory = _cache.name_index()
    try:
        entries = json.loads((directory / name_index.METADATA).read_text(encoding="utf-8"))
        entries = entries.get("ecosystems") or {}
    except (OSError, ValueError, AttributeError):
        entries = {}
    counts = " · ".join(
        f"{eco} {int((entries.get(eco) or {}).get('count') or 0):,}"
        for eco in name_index.FILES if (directory / name_index.FILES[eco]).is_file()
    )
    missing = [eco for eco, filename in name_index.FILES.items()
               if not (directory / filename).is_file()]

    age = datasets.NAME_INDEX.age()
    aged = f"{age:.1f} days old" if age is not None else "age unknown"
    if missing:
        return Check(
            "index", "warn",
            f"{aged} — {counts}; no list for {', '.join(missing)}, so a project declaring "
            "those dependencies fails its existence check",
            "valvur update",
        )
    if age is None or datasets.NAME_INDEX.stale(age):
        return Check(
            "index", "warn",
            f"{aged} (threshold {datasets.NAME_INDEX.inconclusive_after_days:g}) — "
            f"{counts}; a name "
            "registered since is reported as nonexistent",
            "valvur update",
        )
    on_disk = _cache.human_size(_cache._tree_size(_cache.name_index()))
    return Check("index", "ok",
                 f"{aged} — {counts}; {on_disk} on disk ({_cache.fetch_note('index')})")


def _check_kev() -> Check:
    """The catalog a scan would rank with, its release day and age (D23)."""
    kev = LocalProvider()
    if kev.kev_age_days is None:
        return Check("kev", "info", _cache.KEV_ABSENT_MEANS)
    when = f"catalog {kev.kev_catalog}" if kev.kev_catalog else "no release date, aged by fetch"
    means = (_cache.KEV_PRESENT_MEANS if kev.kev_source == "host cache"
             else _cache.KEV_ABSENT_MEANS)
    checked = kev.kev_checked_days
    # D76: the catalog's own date stays its age, and a recent check says why it is not stale.
    newest = ", CISA's newest" if checked is not None and \
        checked <= datasets.KEV.refresh_after_days else ""
    return Check("kev", "info",
                 f"{kev.kev_source}, {when}{newest}, {kev.kev_age_days:.1f} days old — {means}")


def _check_cache() -> Check:
    """What the host cache holds and how large (D12, R6.5): what `valvur cache`
    printed, one line, with the command that reclaims it."""
    entries = _cache.inventory()
    held = ", ".join(f"{e.name} {_cache.human_size(e.size)}"
                     + (f" ({e.age_days:.0f} days)" if e.age_days is not None else "")
                     for e in entries if e.present) or "empty"
    total = _cache.human_size(sum(e.size for e in entries))
    return Check("cache", "info", f"{_cache.root()} — {held}; total {total}. "
                 "`valvur update --prune` or `--clear` reclaims it.")


def _check_project_file(workspace: Path) -> Check:
    """`.security-scan.toml` against its schema (D10, R6.8): the first invalid key,
    named, since a misspelt `exclud` was otherwise ignored in silence."""
    import tomllib

    path = workspace / ".security-scan.toml"
    if not path.is_file():
        return Check("project file", "info", "none; `valvur init` prints a starter")
    try:
        said = project_schema.problem(toml_input.loads(path.read_text(encoding="utf-8")))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        said = f"it cannot be read as TOML ({exc})."
    if said:
        return Check("project file", "warn", f"{path.name}: {said}",
                     f"fix it; the schema is {project_schema.PATH}")
    return Check("project file", "ok", f"{path.name} is valid")


#: Launchers that resolve the server at start: nothing to compare a path against.
_LAUNCHERS = frozenset({"uvx", "uv", "pipx", "npx", "python", "python3"})


def _check_session(workspace: Path, served: tuple[str, ...] | None) -> Check | None:
    """Whether the server answering is the one the configuration names (30.1.2, C5).

    A client keeps the server it spawned when the session began; a changed `.mcp.json`
    takes effect only when the client starts it again, so the session's tools can be
    another version than the file says. `doctor` knows its own version and
    executable: where the configured command resolves to a path, it compares."""
    import shutil
    import sys

    if served is None:
        return None              # a terminal has no session to check
    running = Path(sys.argv[0])
    names = served
    serving = f", serving {len(names)} tools: {', '.join(names)}" if names else ""
    for label, command, args in _configured_servers(workspace):
        if command in _LAUNCHERS:
            continue                 # resolved at start by the launcher: cannot compare
        found = shutil.which(command) if "/" not in command else command
        if found is None or Path(found).expanduser().resolve() == running.resolve():
            continue
        line = " ".join([command, *args])
        return Check("session", "warn",
                     f"this server is {__version__} at {running}{serving}; {label} "
                     f"names {line}; restart the client to use it",
                     "restart the MCP server from the client, or the client itself")
    return Check("session", "ok", f"this server is {__version__} at {running}{serving}")


def _configured_servers(workspace: Path) -> list[tuple[str, str, list[str]]]:
    """The command each project-level client file names for valvur."""
    found = []
    for label in (".mcp.json", ".kiro/settings/mcp.json"):
        data = _read_json(workspace / label) or {}
        entry = (data.get("mcpServers") or {}).get("valvur")
        if isinstance(entry, dict) and entry.get("command"):
            found.append((label, str(entry["command"]),
                          [str(a) for a in entry.get("args") or []]))
    return found


def _check_settings() -> Check:
    """What is in effect and where each came from (D11, R6.7): the variable, the
    machine's file, or nothing set."""
    problem = _settings.problem()
    if problem:
        return Check("settings", "warn", problem,
                     f"fix the file, or remove it to take the defaults: {_settings.path()}")
    effective = _settings.effective()
    if not effective:
        return Check("settings", "info", f"the defaults; {_settings.path()} sets nothing")
    return Check("settings", "info", "; ".join(f"{key} = {value} ({source})"
                                               for key, value, source in effective))


def _check_selinux(workspace: Path) -> Check:
    system = _platform()
    if system != "Linux":
        return Check("selinux", "ok", f"not applicable on {system}")
    if not _selinux_enforcing():
        return Check("selinux", "ok", "not enforcing")
    # Since R3.9 the source is streamed into the Scan Container and never mounted
    # (ADR-0022), so its label no longer matters, and ADR-0017's accepted cost, a
    # failed first run on RHEL, is gone. valvur labels its own mounts `:z`.
    ignored = (f"; {RELABEL_ENV}=1 no longer relabels anything"
               if _settings.get("selinux_relabel") == "1" else "")
    return Check("selinux", "ok",
                 "enforcing; the source is never mounted, and valvur labels its own "
                 f"mounts{ignored}")


def _check_workspace(workspace: Path) -> Check:
    """How much a scan here will read, and the directory that would drop most of
    it (29.1.2). The first gate's tree held 107,544 files, 103,251 of them in
    one gitignored archive, and nothing said so until the budget was spent."""
    prefixes = exclusions.excluded_prefixes(workspace)
    try:
        chosen = fileset.build(workspace)
    except Refusal as refused:
        # A walk past the ceiling refuses before any container starts (ADR-0021).
        return Check("workspace", "fail", str(refused).splitlines()[0],
                     "add the largest directories to [scan] exclude, or make it a repository")
    files, largest = len(chosen.files), fileset.largest(chosen.files)
    named = ", ".join(f"{d} {n:,}" for d, n in largest) or "none"
    excluded = f"; excluded: {', '.join(prefixes)}" if prefixes else ""
    if files >= exclusions.LARGE_TREE and largest and largest[0][0] != ".":
        top, count = largest[0]
        return Check(
            "workspace", "warn",
            f"{files:,} files to scan — {top} holds {count:,}{excluded}",
            f'[scan] exclude = ["{top}"] in .security-scan.toml, if it is not source: a scan '
            "reads every file it is not told to skip, and the first gate spent its whole "
            "budget on one such directory",
        )
    return Check("workspace", "ok", f"{files:,} files to scan; largest {named}{excluded}")


# ----------------------------------------------------------------- MCP clients


def _check_mcp(workspace: Path) -> Check:
    """Which agent, if any, has been told about this server — every client in
    `mcp.clients` (29.2.2), each file in its own shape, and whether the command
    it names is on PATH (10.2's claim 3: a server that cannot start must not
    look like one that does nothing)."""
    home = Path.home()
    found: list[str] = []

    claude_disabled = _claude_disabled(workspace, home)
    for entry in _clients.CLIENTS:
        for shown, path in _clients.lookups(entry, workspace, home, _platform()):
            disabled_by = claude_disabled if entry.key == "claude-code" else {}
            found += _configured_in(shown, path, entry.shape, disabled_by=disabled_by)
            if entry.key == "claude-code" and shown == "~/.claude.json":
                # Claude Code's user file also scopes servers to a project.
                found += _servers_in("~/.claude.json [this project]", path,
                                     project=str(workspace), disabled_by=claude_disabled)
    if not found:
        found.append("no MCP client configuration names valvur here (Claude Code: "
                     ".mcp.json, ~/.claude.json; Kiro: .kiro/settings/mcp.json; nine more "
                     "in `valvur doctor --client`); the CLI needs none")
    switched_off = _kiro_switched_off(workspace, home)
    if switched_off:
        found.append(f"kiroAgent.configureMCP is Disabled in {switched_off}, so Kiro "
                     "starts no MCP server at all")
    return Check("mcp", "info", "; ".join(found))


def _check_skill(workspace: Path) -> Check:
    """Whether this project carries the skill where a client reads it (`skill.LOCATIONS`),
    and whether it is this valvur's (R15.4, D40): an older copy tells an agent about
    tools and rules this server no longer has, or lacks those it has."""
    present, stale = [], []
    for where in skill.LOCATIONS.values():
        path = workspace / where / "SKILL.md"
        if not path.is_file():
            continue
        found = skill.version(path.read_text(encoding="utf-8", errors="replace"))
        if found == __version__:
            present.append(f"{where}/, version {found}, this valvur's")
        else:
            present.append(f"{where}/, version {found or 'unnamed'}, not this valvur's "
                           f"{__version__}")
            stale.append(where)
    if not present:
        return Check("skill", "info",
                     "no project skill (Claude Code: .claude/skills/valvur/; Kiro: "
                     ".kiro/skills/valvur/; Codex and VS Code: .agents/skills/valvur/)",
                     "`valvur init --write` adds it; in Claude Code the plugin brings it "
                     "to every project: `/plugin install valvur@valvur`")
    if stale:
        return Check("skill", "warn", "; ".join(present),
                     "; ".join(f"remove {where}/ and run `valvur init --write`"
                               for where in stale))
    return Check("skill", "ok", "; ".join(present))


def _read_json(path: Path) -> dict | None:
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        return None
    except ValueError:
        return {"__unreadable__": True}
    return data if isinstance(data, dict) else {}


def _servers_in(shown: str, path: Path, *, project: str | None,
                disabled_by: dict[str, str], key: str = "mcpServers") -> list[str]:
    data = _read_json(path)
    if data is None:
        return []
    if data.get("__unreadable__"):
        return [f"{shown}: unreadable (not JSON)"]
    if project is not None:
        data = (data.get("projects") or {}).get(project) or {}
    return _named(shown, data.get(key) or {}, disabled_by)


def _named(shown: str, servers: dict, disabled_by: dict[str, str]) -> list[str]:
    """The servers in a map that name valvur, each as one line — and whether the
    program each names is on PATH (29.2.2)."""
    import shutil

    out = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        program = spec.get("command")
        args = spec.get("args") or []
        if isinstance(program, dict):   # Zed's older shape: command = {path, args}
            args = program.get("args") or args
            program = program.get("path")
        command = " ".join([str(program or ""), *map(str, args)])
        if name != "valvur" and "valvur" not in command:
            continue
        line = f"{shown}: {name} ({command.strip()})"
        if spec.get("disabled") is True:
            line += ", DISABLED"
        elif name in disabled_by:
            line += f", DISABLED in {disabled_by[name]}"
        if program and shutil.which(str(program)) is None:
            line += f", `{program}` is not on PATH"
        out.append(line)
    return out


def _configured_in(shown: str, path: Path, shape: str, *,
                   disabled_by: dict[str, str]) -> list[str]:
    """One client's file, in its own shape (29.2.2)."""
    if shape.startswith("json-"):
        return _servers_in(shown, path, project=None, disabled_by=disabled_by,
                           key=shape.split("-", 1)[1])
    if shape == "toml":
        import tomllib

        try:
            data = toml_input.loads(path.read_text(encoding="utf-8"))
        except OSError:
            return []
        except tomllib.TOMLDecodeError:
            return [f"{shown}: unreadable (not TOML)"]
        return _named(shown, data.get("mcp_servers") or {}, disabled_by)
    # YAML, without a parser: Continue's list of `- name:` entries, read by line.
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    entries: dict[str, dict] = {}
    current: dict | None = None
    for raw in lines:
        text = raw.strip()
        if text.startswith("- name:"):
            current = entries.setdefault(text.split(":", 1)[1].strip(), {"args": []})
        elif current is not None and text.startswith("command:"):
            current["command"] = text.split(":", 1)[1].strip()
        elif current is not None and text.startswith("- ") and "args" in current:
            current["args"].append(text[2:].strip())
    return _named(shown, entries, disabled_by)


def _claude_disabled(workspace: Path, home: Path) -> dict[str, str]:
    """Servers a Claude Code settings file has switched off, by name."""
    disabled: dict[str, str] = {}
    for shown, path in (
        (".claude/settings.json", workspace / ".claude" / "settings.json"),
        (".claude/settings.local.json", workspace / ".claude" / "settings.local.json"),
        ("~/.claude/settings.json", home / ".claude" / "settings.json"),
    ):
        data = _read_json(path) or {}
        for name in data.get("disabledMcpjsonServers") or []:
            disabled.setdefault(str(name), shown)
    return disabled


def _kiro_switched_off(workspace: Path, home: Path) -> str:
    user = (home / "Library" / "Application Support" if _platform() == "Darwin"
            else home / ".config") / "Kiro" / "User" / "settings.json"
    candidates = [(".vscode/settings.json", workspace / ".vscode" / "settings.json"),
                  ("Kiro user settings", user)]
    for shown, path in candidates:
        data = _read_json(path) or {}
        if str(data.get("kiroAgent.configureMCP", "")).lower() == "disabled":
            return shown
    return ""


# --------------------------------------------------------------------- network

#: What `full` reaches, from the one table (26.2.2).
FULL_HOSTS = egress.FULL_HOSTS


def _first_run_hosts() -> list[tuple[str, int]]:
    """The hosts a first run — or `valvur update` — fetches from, honouring every
    mirror setting the air-gapped guide documents."""
    from urllib.parse import urlsplit

    hosts: list[tuple[str, int]] = []

    def registry(reference: str) -> None:
        try:
            host = oci.Reference.parse(reference).host
        except oci.RegistryError:
            return                       # a local tag such as valvur:dev
        name, _, port = host.partition(":")
        hosts.append((name, int(port) if port.isdigit() else 443))

    def url(raw: str) -> None:
        parts = urlsplit(raw)
        if parts.hostname:
            hosts.append((parts.hostname, parts.port or (80 if parts.scheme == "http" else 443)))

    registry(_image_reference())
    registry(db_repository() or DEFAULT_DB_REPOSITORY)
    mirror = _settings.get("name_index_url")
    if mirror:
        url(mirror)
    else:
        registry(name_index.published.repository())
    url(_settings.get("kev_url") or _settings.default("kev_url"))
    url(_settings.get("epss_url") or _settings.default("epss_url"))
    return list(dict.fromkeys(hosts))      # deduplicated, first occurrence's order


def _check_network(asked: bool, *, fetch_due: bool) -> Check:
    if not asked:
        return Check("network", "ok", "not probed (valvur doctor --network)")
    from concurrent.futures import ThreadPoolExecutor

    first = _first_run_hosts()
    full = [(h, 443) for h in FULL_HOSTS]
    with ThreadPoolExecutor(max_workers=8) as pool:
        first_up = list(pool.map(lambda hp: _reachable(*hp), first))
        full_up = list(pool.map(lambda hp: _reachable(*hp), full))

    def describe(label: str, hosts: list[tuple[str, int]], up: list[bool]) -> str:
        down = [h for (h, _), ok in zip(hosts, up, strict=True) if not ok]
        if not down:
            return f"{label}: {', '.join(h for h, _ in hosts)} reachable"
        others = len(hosts) - len(down)
        return (f"{label}: {', '.join(down)} UNREACHABLE"
                + (f" ({others} other{'s' if others != 1 else ''} reachable)" if others else ""))

    detail = "; ".join([
        describe("first run and `valvur update`", first, first_up),
        describe("`full`", full, full_up),
    ])
    if not all(first_up):
        return Check(
            "network", "fail" if fetch_due else "warn", detail,
            "a first run and `valvur update` need the first group; once the cache is "
            "filled, `offline` scans need none of these. Behind a mirror, see "
            "docs/AIR-GAPPED.md",
        )
    if not all(full_up):
        return Check("network", "warn", detail,
                     "`full` needs the second group; `offline` (the default) needs none")
    return Check("network", "ok", detail)


# --------------------------------------------------------------------- report


def failed(checks: list[Check]) -> bool:
    return any(c.level == "fail" for c in checks)


#: What `--bundle` may carry (28.3.6), and all it may carry: a test holds the
#: archive to this set. Never source, never `raw/`, never `findings.json` — a
#: bug report needs the facts of the machine and the run, not the repository.
BUNDLE_MEMBERS = ("doctor.txt", "versions.txt", "run.json")


def _record_for_bundle(run_json: Path) -> bytes | None:
    """The last scan's record as the bundle may carry it, or None when it cannot be
    read. On a rescan `resolution` says which Finding went and which came, by rule
    and path; a bundle never holds a finding, so it keeps how many and drops which."""
    import json
    from collections import Counter

    try:
        record = json.loads(run_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    resolution = record.get("resolution")
    if resolution is not None:
        went = resolution.get("earlier") if isinstance(resolution, dict) else None
        came = resolution.get("new") if isinstance(resolution, dict) else None
        states = Counter(str(e.get("now")) for e in went or [] if isinstance(e, dict))
        record["resolution"] = {"earlier": dict(sorted(states.items())),
                                "new": len(came or [])}
    return (json.dumps(record, indent=2) + "\n").encode("utf-8")


def bundle(workspace: Path, checks: list[Check], out_dir: Path) -> Path:
    """A tarball for an issue: the doctor report, the versions of everything
    involved, and the last scan's `run.json` when there is one. Written to
    `out_dir` as `valvur-doctor-<utc stamp>.tar.gz`, and returned."""
    import io
    import platform
    import tarfile
    from datetime import UTC, datetime

    workspace = Path(workspace).resolve()
    run_json = workspace / RESULTS_DIR / "run.json"
    report = render(checks, workspace)
    record = _record_for_bundle(run_json) if run_json.is_file() else None
    if not run_json.is_file():
        report += "\nno scan has run in this workspace: run.json not included\n"
    elif record is None:
        report += "\nrun.json could not be read: not included\n"
    versions = "\n".join([
        f"valvur {__version__}",
        f"python {platform.python_version()} ({platform.python_implementation()})",
        f"platform {platform.platform()}",
        f"runtime {_runtime_line()}",
        f"image {_image_reference()}",
        f"database age_days {_cache.db_age_days()}",
        f"index age_days {_cache.name_index_age_days()}",
    ]) + "\n"
    members: list[tuple[str, bytes]] = [
        ("doctor.txt", report.encode("utf-8")),
        ("versions.txt", versions.encode("utf-8")),
    ]
    if record is not None:
        members.append(("run.json", record))

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    archive = out_dir / f"valvur-doctor-{stamp}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in members:
            if name not in BUNDLE_MEMBERS:   # the allow-list is the contract, not a hope
                raise ValueError(f"{name} is not a bundle member")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int(datetime.now(UTC).timestamp())
            tar.addfile(info, io.BytesIO(data))
    return archive


def _runtime_line() -> str:
    runtime = _find_runtime()
    if runtime is None:
        return "none found"
    return f"{runtime}: {_runtime_version(runtime) or 'version unknown'}"


def settings_report() -> str:
    """`doctor --settings` (04, Requirement 1.3): every machine setting, with the value
    in use and where it came from. The three defaults the host works out are worked out
    here; where no runtime is found, the line says how one is looked for."""
    found = {"image": default_image, "cache": lambda: str(_cache.root().parent),
             "runtime": _find_runtime}
    lines = ["settings: each value in use, and where it came from"]
    for key, value, source in _settings.effective(all=True):
        if source == "default" and key in found:
            try:
                value = found[key]()
            except _runner.NoContainerRuntime:
                pass                       # the row's own line says how one is looked for
        lines.append(f"  {key} = {value} ({source})")
    return "\n".join(lines)


def render(checks: list[Check], workspace: Path | None = None) -> str:
    marks = {"fail": "FAIL", "warn": "warn", "info": "info", "ok": "ok", "skip": "skip"}
    lines = [f"valvur {__version__} doctor" + (f" — {workspace}" if workspace else "")]
    for check in checks:
        lines.append(f"  {marks[check.level]:<5} {check.name}: {check.detail}")
        if check.fix and check.level in ("fail", "warn"):
            lines.append(f"        fix: {check.fix}")
    failures = [c for c in checks if c.level == "fail"]
    lines.append("")
    if failures:
        lines.append(f"not ready: {len(failures)} check{'s' if len(failures) != 1 else ''} "
                     "would fail a scan here.")
    else:
        lines.append("ready: a scan will run here.")
    return "\n".join(lines)
