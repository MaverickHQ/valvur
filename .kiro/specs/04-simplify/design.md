# Design: 04, simplify

**Status:** drafted 2026-12-24, from the tree at `986769f` (1.7.0); reworked that day after the plan review (27 findings): the fetch's interface, where each piece sits in the layers, what `checked` holds, the cache's rows, the command's interface, and the order of the lanes. The decisions are D83a to D83p. §Seams under test is proposed.

## Overview

Nothing new is built. Six things that are each held in two or more places are brought to one place, and the tests are made to fail only for the change under test. The order is chosen so that each part makes the next one safer:

```
0 preflight ─ 1 the hook, the lane ─ 2 tests: hermetic, named ─ 3 settings ─ 4 datasets ─ 5 commands ─ 6 container suites, the workflows 👤 ─ 7 the image lane ─ 8 the guard
```

Phase 1 builds `scripts/lane.sh gate` beside the hook, so that every later phase has its gate on a remote machine from the start. Phase 2 goes next because every later phase is a refactor, and a refactor is only as safe as its tests are honest. Phases 3, 4 and 5 run one after the other: 3 edits call sites in the modules 4 then reshapes, and 3 and 5 both edit `cli.py`. Phase 6 holds the one diff to the workflows, which the owner reads before it is committed. Phase 8 measures that nothing a scan reports has changed, and is the release gate's evidence.

## Architecture

Found on 2026-12-24, unless a line says otherwise.

**The layers** (`scripts/layers.toml`): `core` < `infra` < `app` < `surfaces`. `settings`, `datasets`, `cache` and the three `name_index` modules are `infra`; `fetching`, `updating`, `doctor`, `operations` and `provenance` are `app`; `cli` is `surfaces`. Nothing in this design moves a module to another layer.

**What exists, and what changes:**

| part | today | after |
|---|---|---|
| `settings.py` | `ENVIRONMENT`: 16 names to variables. Defaults at the call sites. `effective()` lists the settings that are set. | A row per setting: name, variable, default, and one line of meaning. `default(key)` and `describe()` read it. Call sites ask for the default. |
| `cache.py` | The place of each dataset is a function of its own (`trivy_db()`, `name_index()`, and so on). `inventory()` lists the database, the index, KEV, EPSS and `reuse`; `--clear` removes what it lists. `FETCH_MB` has no entry for OSV. | `PLACES` names each dataset's place by its key; the functions read it. `inventory()` has a row for each top-level place and keeps `reuse`'s row, so OSV's databases are listed and cleared. |
| `datasets.py` | `Dataset` and `ALL`: title, thresholds, mirror setting, a sentence on the verifier, the age reader, and `checked`, which is D76's reader of when a check last found the data newest. | Each row also holds `source`, its default source. `place` is read from `cache.PLACES`. The existing `checked` is untouched. |
| `fetching.py`, `updating.py` | Each orchestrates in its own order (`ensure_data`; `updating.run`). Some datasets already share the function underneath (a scan's `_ensure_malicious` calls `updating.refresh_malicious`); which do is recorded in phase 4's first slice. | The orchestration stays as it is. Underneath, one function per dataset fetches from a source, checks, writes, and says which checks it made. `fetching.FETCH` names the six. |
| `cli.py` | 861 lines. `build_parser` registers every command; handlers are `_cmd_*`; five wrappers are called only by tests. | `cli.py` holds `main` and the `COMMANDS` table. Each command is `valvur/commands/<name>.py` with `register(subparsers)` and `run(args, runner=None)`. What commands share is `valvur/commands/_shared.py`. |
| `tests/` | 351 files, no suite names. 22 files run `git` under the developer's configuration. Three tests list every container or volume on the machine. | `tests/suites.toml` names each file's suite; `conftest.py` marks from it and gives git a clean configuration; `scripts/check_tests.py` holds both. |
| the container suites | `ci.yml:194` and `release.yml:611-612` each spell the `pytest` lines. | Both call `scripts/container_suites.sh`. |
| the lanes | `verify.sh` on the developer's machine. For a remote machine, command lines kept outside the repository. | `scripts/lane.sh gate`, `run` and `image`, on this machine or through the remote runner a variable names. |

**New files:** `src/valvur/commands/` (`__init__.py`, `_shared.py` and ten modules), `tests/suites.toml`, `scripts/check_tests.py`, `scripts/container_suites.sh`, `scripts/lane.sh`, `scripts/same_findings.py`.

**The layers' file** gains, under `surfaces`: `valvur.commands`, `valvur.commands._shared` and the ten command modules. Nothing else is added, and no module changes layer. Three imports the first draft planned would have failed `scripts/check_layers.py`, and are avoided as D83c, D83e, D83f and D83g say: `cache` never imports `datasets`; `osv_offline` never imports `fetching`; no command imports `cli`.

## Decisions (D83; the owner's nine answers of 2026-12-24 are in `requirements.md`)

Each row gives the decision, what was set aside, and the fallback if it does not hold.

### D83a: A setting's row holds its default as a string, or a note
The row is `Setting(key, variable, default, meaning, default_note="")`. A fixed default is a string (`"mirror.gcr.io/aquasec/trivy-db:2"`). A default worked out on the machine (the cache's folder, the runtime, the image of this version) has `default=None` and a one-line `default_note`; the code that works it out stays where it is. Set aside: a callable in the row, which would make `infra`'s table import the runner. Fallback: none needed; the note is always possible.

### D83b: `ENVIRONMENT` stays, derived
`ENVIRONMENT` and `RETIRED` are read by tests and by `doctor`. They become views of the table, so no caller changes. Set aside: renaming them. Fallback: none.

### D83c: The place is the cache's, the source is the dataset's, and the fetch lives in `app`
`cache.PLACES: dict[str, str]` maps each dataset's key to its path under the cache root; `cache`'s own functions read it. `Dataset` gains `source` and a `place` property that reads `cache.PLACES` (`datasets` already imports `cache`; the reverse would be a cycle). The function that fetches is in neither: it needs the runner and the registry client, which are above `infra`. `fetching.FETCH: dict[str, Callable[[FetchContext], FetchResult]]` is keyed by `Dataset.key`. A test holds that `PLACES`, `FETCH` and `ALL` have the same six keys. Set aside: a callable in the row (an upward import), and `inventory()` reading `datasets.ALL` (a cycle). Fallback: if one dataset's two paths cannot be made one without changing what a scan does, that dataset keeps both, the test names it, and the hand-off says why.

### D83d: One function per dataset underneath; the two orchestrations stay
`FetchContext` carries what any of the six needs: the runner (the database's pull runs in a container), the Workspace's files (OSV fetches per ecosystem found), `say` (events), `build` (may the index or the malicious list be built from its sources: `update` only), and `on_refused` (stop, or report). `FetchResult` carries `records` (none, one, or one per ecosystem for OSV), `failed` (the Scanner a failure costs, and why: what a scan's `unfetched` holds today), and `ok`. `updating.run` turns events into its lines of text at its own edge.

`ensure_data` and `updating.run` keep their own order, locks and early return. These differences are 1.7.0's, and each is pinned in phase 4's first slice before any code moves: `update` alone builds from the registries; a refused signature stops a scan and is reported by `update`; a scan asks the registry for sizes first, to announce them; `update` runs the database, KEV, EPSS, the index with the malicious list, then OSV, and a scan runs the database, the index, the malicious list, KEV, EPSS, then OSV; `update` returns early when the database fails; `update` takes one lock for the index and the malicious list; a scan fetches what is absent or stale and nothing when `fetch = never`, and `update` fetches all, or the stale with `--if-stale`. One thing changes (Requirement 2.8): `update`'s branch for the malicious list alone catches a refused signature as the index's branch does. Fallback: as D83c's.

### D83e: `checked` is what the fetch did, returned by the function that did it
Each fetch function returns, with its record, the list of checks it made on the path it took, from a fixed vocabulary in `datasets.CHECKS`: `signature`, `digests`, `count`, `order`, `format`, `tls`, `puller` (what the Scanner's own pull verifies). `fetch_record(what, source, size_mb, seconds, checked, **extra)` stays in `fetching` and writes the list. `osv_offline` returns the facts and `fetching` makes OSV's record, so no `infra` module imports `app`. The image is not a dataset; its record's `checked` is `["runtime"]`. The words for each dataset and source are not written here from reading: they are recorded by the tests of phase 4 from what the code does (the method of Requirement 9), and the table of dataset by source is then written into `docs/AIR-GAPPED.md`. Two cases are held by name (Requirement 2.9): a static mirror of the index or of the malicious list does not say `signature`, and a mirror over `http://` does not say `tls`. Fallback: none.

### D83f: The cache's rows are its places, and `reuse` keeps its row
`inventory()` makes one row per distinct top-level entry of `cache.PLACES`, then `reuse`'s row as today. The malicious list's place is under the index's, so it is counted in the index's row. OSV's row gives the oldest ecosystem's age, as the index's row gives its oldest part's, and the number of ecosystems held as its detail. An absent OSV row says that a scan fetches each ecosystem's database when it first needs it, with no size: `FETCH_MB` gains no entry, and `fetch_note` handles a dataset with none. The exact sentences are written in the slice and held by its tests. `tests/test_gate_cache.py`'s list of rows gains `osv` and loses none. Fallback: none.

### D83g: One module per command, the old names kept as they are printed
Each module has `register(subparsers)` and `run(args, runner=None)`: `cli.main(argv, runner=...)` passes the runner on, as it does to `_cmd_*` today, and the tests that inject one keep working. What commands share (the printing of the cache, of a Suppression, the interrupt handling) moves to `valvur/commands/_shared.py`; a command imports `_shared` and never `cli`. `tests/test_cli_commands.py`'s assertion that every handler is named `_cmd_*` is restated in the first slice as: every printed name in `COMMANDS` maps to a module with `register` and `run`. The modules are `valvur/commands/scan.py` and so on: `scan`, `update`, `read` (which serves `findings`, `status` and the old name `explain`), `doctor`, `gate`, `suppress`, `init`, `check`, `cache`, `mcp`. `cli.COMMANDS` maps each printed name to a module. Registration order is the order of 1.7.0's `--help`. Set aside: entry points discovered by scanning the package, which would make the order of `--help` depend on file names. Fallback: none.

### D83h: The five wrappers go, and their tests move to what they wrapped
`_database_needs_refresh`, `_name_index_needs_refresh`, `_refresh_name_index`, `_ensure_image_for_update` and `_refresh_kev` are deleted. Each test that called one calls the function it wrapped. A test whose only subject was the wrapper is deleted, and the hand-off names it. Fallback: none.

### D83i: A test file's suite is a line in `tests/suites.toml`
Three lists: `product`, `pipeline`, `documents`. `conftest.py`'s collection hook adds the marker; `pyproject.toml` declares the three. `scripts/check_tests.py`, a step of `verify.sh`, fails when a `test_*.py` is in none or in two. A file that exercises two things goes where its failure would send the reader first, and the first lines of `suites.toml` say so. Fallback: none.

### D83j: What a test may not do is checked by reading the test, with a list of exceptions
`scripts/check_tests.py` reads each test file's syntax tree for the three calls of Requirement 4.5. The exceptions are a table in the same file as the suites, `[[allowed]]` with `file`, `call` and `reason`. Today's uses that are sound go in the list at the start, each with its reason; the ones Requirement 4.1 to 4.4 fix do not. Fallback: a call the tree cannot classify is reported, not passed.

### D83k: Git gets a clean configuration from one fixture
An autouse fixture in `conftest.py` sets `GIT_CONFIG_GLOBAL` to an empty file and `GIT_CONFIG_NOSYSTEM=1` for every test not marked `e2e`. A test that needs an identity sets it in its own repository, as most do. Fallback: a test that must read the real configuration is marked and listed in `[[allowed]]`.

### D83l: `container_suites.sh` takes the interpreter as its argument
`scripts/container_suites.sh <python> [--timing]`, with `VALVUR_IMAGE` in the environment. It runs the constraint files and `test_not_cuttable.py`, then `-m e2e` without the constraint files (so none runs twice), then, with `--timing`, `-m timing`. It runs `"$1" -m pytest`, and never puts the interpreter's folder on the `PATH`. CI passes the project's `.venv/bin/python` and `--timing`; the release passes `$VENV/bin/python`. Set aside: a composite action, which a developer cannot run on a machine of their own. Fallback: none.

### D83m: The guard on Findings is a script, run on Linux
`scripts/same_findings.py --released 1.7.0 --workspaces <dir>` installs the published wheel in a temporary environment, scans each Workspace with it and with the tree's valvur, each with `--fresh` and its own `--out`, on one copy of the data, and compares each Finding's Fingerprint and tier and each Workspace's Status. The Workspaces are the acceptance set's, prepared as `scripts/acceptance.py` prepares them. It prints one line per Workspace and ends non-zero on any difference. It is not a test in the suite: it needs the published image and ten minutes. If 1.7.0 is not yet published it ends with a line saying so (Requirement 8.7). Fallback: if a published wheel cannot run against the cache the tree uses, each side gets a copy of the cache taken at the same moment.

### D83n: `lane.sh` reaches a remote machine through one variable
`VALVUR_LANE_REMOTE` holds a command that runs its one argument, a shell script, on a remote Linux machine. Unset, every lane runs here and says so. Set, `lane.sh` sends the tree as it is: the commit of `origin/main` it stands on, which the remote fetches from the public repository, and one patch from that commit to the working tree, committed or not, compressed and sent inside the command, in pieces when it is large. Nothing is pushed, and nothing is committed or signed on the remote. `gate` runs `scripts/verify.sh` there, whole; `run '<command>'` runs any command on that tree; `image` is Requirement 7.2's five steps. Nothing in the script names a machine, an account or a path outside the tree. Fallback: none.

### D83o: The contracts are compared once, by a command, not by a test
Requirement 8.5 is checked at the gate by `git diff 986769f -- tests/eval/baseline.json docs/PROTOCOL.md tests/test_contract.py tests/test_reply_schema.py`, empty, with its output in the hand-off. Set aside: a test in the suite, which would fail at the next legitimate re-base of the baseline and in any shallow checkout. Fallback: none.

### D83p: Private tooling is specified elsewhere
The maintainer's landing script and the remote machine's upkeep are not in this design (the owner's rule of 2026-12-13; open decisions 9 and 10). Fallback: none.

**ADR notes.** No choice here changes a locked decision, so no ADR is written. D83c, D83e and D83g fix interfaces that 05 and 06 will use; each is recorded in the hand-off as an ADR note, for the owner at the release gate.

## Components and interfaces

| component | responsibility | interface | called by |
|---|---|---|---|
| `settings` | every machine setting, once | `SETTINGS`, `get(key)`, `default(key)`, `describe()`, `effective(all=False)` | every module that reads a setting; `doctor`; `scripts/generate_docs.py` |
| `valvur doctor --settings` | show all 16, each with its value and its source | the flag; the report's other lines unchanged | an operator |
| `cache.PLACES` | where each dataset lies under the cache root | `dict[key, relative path]`; `inventory()`, `clear()` | `datasets`, `fetching`, `updating`, `doctor` |
| `datasets` | every dataset, once | `Dataset` with `source` and `place`; `ALL`; `CHECKS` | `fetching`, `updating`, `doctor`, `provenance` |
| `fetching.FETCH` | fetch, check, write, and say what was checked: one function per dataset | `FETCH[key](FetchContext) -> FetchResult` | `fetching.ensure_data`, `updating.run` |
| `commands/<name>` | one command's arguments and its handler | `register(subparsers)`, `run(args, runner=None) -> int` | `cli.main` through `cli.COMMANDS` |
| `commands/_shared` | what more than one command prints or handles | functions; imports nothing from `cli` | the command modules |
| `tests/suites.toml` | each test file's suite; the exceptions to the test rules | TOML: `product`, `pipeline`, `documents`, `[[allowed]]` | `conftest.py`, `scripts/check_tests.py` |
| `scripts/check_tests.py` | every file in one suite; no banned call outside the exceptions | exit 0, or 1 with `file:line: reason` lines | `verify.sh` |
| `scripts/container_suites.sh` | start the container suites one way | `<python> [--timing]`, `VALVUR_IMAGE` | `ci.yml`, `release.yml`, `lane.sh image` |
| `scripts/lane.sh` | one command for each lane | `gate`, `run '<command>'`, `image`; `VALVUR_LANE_REMOTE` | a developer, a session |
| `scripts/same_findings.py` | 1.7.0 and the head report the same | `--released`, `--workspaces`; one line each, exit 0 or 1 | the release gate (phase 8) |

## Failures and recovery

- **A refactor changes a result.** Phases 3 to 5 each end with the unit gate, and phase 8 with the three measurements of Requirement 8. A difference found in phase 8 is traced with `git bisect` over the spec's commits, each of which passes the gate by itself.
- **`--help` moves by a byte.** The golden test fails in the slice that moved it. Nothing is re-recorded except `doctor.txt`, once, for `--settings`.
- **A dataset's two paths will not merge.** D83c's fallback: it keeps both, by name, and the hand-off says why.
- **The rehearsal fails.** The branch has not landed; fix and rehearse again. The diff the owner approved is shown again if `release.yml` changes after approval.
- **The owner does not approve the `release.yml` diff.** Phase 6 lands CI's use of the script alone; Requirement 6.1's release half, 6.3 and Requirement 10 are recorded as not built, with the diff kept in the hand-off.
- **Irreversible steps.** There are two, and both are the owner's: the landing, and the first push of the branch to the public repository. The landing is undone by a revert that lands the same way. A push cannot be taken back, so before the first one the tree and every commit message are searched for the names D83p keeps out.
- **1.7.0 is not published.** The preflight stops and says so; phases 1 to 7 need only the tag, and phase 8 waits (Requirement 8.7).
- **The remote runner is not set, or the machine is busy.** `lane.sh` runs here and says so. While the owner's benchmark runs on the developer's machine, a session does not run the gate or a container there: it waits for the remote, or for the owner's word that the machine is free.

## Seams under test

**Status: proposed 2026-12-24**

| seam | what it catches | what it misses | fakes at the boundary |
|---|---|---|---|
| S1 `settings`: `get`, `default`, `describe`, `effective(all=True)` | a default that differs from 1.7.0's; a setting with no meaning; a retired variable that stops working | whether the meaning is well written | the environment and a temporary `config.toml` |
| S2 the generated blocks of `docs/CLI.md` and `docs/AIR-GAPPED.md`, through `scripts/generate_docs.py --check` | a table that omits a setting; a count of commands that differs from the table's | prose outside the generated blocks | none |
| S3 `valvur doctor --settings`, through `cli.main` | a setting missing from the report; a wrong source; the plain report changing | how it reads on a narrow terminal | the environment; the runtime, as `test_doctor.py` fakes it |
| S4 `fetching.FETCH[key]`, and `ensure_data` and `updating.run` above it | a scan and `update` making different requests of one source; an order, a lock or an early return that moved; a record without `checked`, or with a check that was not made; a field lost | the real registries' behaviour | `tests/fake_registry.py`; a loopback HTTP server; the runtime |
| S5 `cache.inventory()` and `valvur update --clear` and `--prune`, through `cli.main` | a dataset with no row; a file counted twice; a dataset left after clearing | sizes on a real 600 MB cache | a temporary cache root with small files |
| S6 `cli.main(argv)` and `--help` | a byte of help moving; a command no longer reached; an exit code changing | terminal colours | the golden files; the service, as `test_cli_commands.py` fakes it |
| S7 `scripts/check_tests.py`, run on a temporary tree | a file in no suite or in two; a banned call; an exception with no reason | a new way of depending on the machine that is not one of the three calls | a temporary `tests/` folder |
| S8 the unit suite itself, run under a hostile git configuration and with untracked files present | a test that reads the developer's configuration or the disk | interference between two real Scan Runs (that is S9's) | `GIT_CONFIG_GLOBAL` pointing at a file that signs, renames the branch and sets a hooks path |
| S9 the container suites, on a Linux machine, with a second scan running | a test that counts every container or volume | a third tool using Docker on the machine | none: real containers |
| S10 `scripts/container_suites.sh`, with a fake interpreter | the arguments and the order of the `pytest` runs; a constraint file run twice; `--timing` | the suites' own results | a script that records its arguments in place of the interpreter |
| S11 `.github/workflows/ci.yml` and `release.yml`, read as text | either naming `pytest` for the container suites itself; the release's call differing from CI's beyond the three inputs | what GitHub does with the file: that is the rehearsal's | none |
| S12 `.githooks/commit-msg`, run on a message file | a phase subject refused; a subject with no type accepted | nothing | none |
| S13 `name_index.build.refresh` and `malicious.refresh` against a static mirror | what valvur does with an altered, a shortened and an unsorted file | a mirror over a real network | a loopback HTTP server serving the six files |
| S14 `scripts/lane.sh`, with a recording remote runner | which steps run, in which order; that the tree travels as a base commit and a patch and nothing is pushed; the fall back to this machine | the remote machine itself | a script named by `VALVUR_LANE_REMOTE` that records its argument |
| S15 `cache.PLACES`, `fetching.FETCH` and `datasets.ALL`, compared | a dataset with a place and no fetch, or a fetch and no row | whether the place is right on a real cache: that is S5's | none |
| S16 `scripts/same_findings.py` on two fixture Results Folders | a Fingerprint, a tier or a Status that differs going unreported | the real acceptance set: that is the owner's checkpoint at the gate | two folders of `findings.json` written by the test |

## Testing strategy

- **Expected values** come from 1.7.0: the golden `--help` files; each default as 1.7.0's code states it, copied into the test before the code moves; each fetch record as 1.7.0 writes it, recorded by a characterisation test in the first slice of phase 4. Never from the code after the change.
- **Characterise, then move.** Each of phases 3, 4 and 5 opens with tests that pin today's behaviour at the seam and pass on the unchanged code. They are the tracer bullets. The refactor follows, with those tests unchanged.
- **Red before green** applies to what is new: `--settings`, `checked`, OSV's row, the clear, `check_tests.py`, `container_suites.sh`, `lane.sh`, the hook, the tag.
- **The unit gate** (`scripts/verify.sh`) closes every phase. From phase 1 it runs through `scripts/lane.sh gate`: on the remote machine when a runner is set, here otherwise. Phase 1's own gate, before `lane.sh` exists, runs here if the owner has said the machine is free, and otherwise waits.
- **The container suites** run on Linux through `scripts/lane.sh run` at the end of phases 2 and 4, through `scripts/lane.sh image` from phase 7, and in CI on the pull request.
- **The rehearsal** (`gh workflow run release.yml --ref <branch>`) is run once, in phase 6, after the owner's approval of the diff.
- **Phase 8's measurements** run on Linux: `eval.py --compare … --exact`, `same_output.py`, `same_findings.py`. The acceptance set runs by `gh workflow run acceptance.yml --ref <branch>`: its path filter does not start it on this pull request.

## Rollout and rollback

1. Phases 0 to 8 are built on `build/04-simplify`, one commit per slice and one phase commit each.
2. The branch is pushed and a pull request opened when phase 5 closes, so CI runs before the workflows change. Before that push: the search of D83p.
3. **The owner's gate, phase 6:** the diff to `ci.yml` and `release.yml`, read before it is committed.
4. The rehearsal, cancelled at the brake.
5. **The owner's gate, stage 8:** the gate record, with Requirement 8's measurements.
6. The owner lands the branch. No release is cut for this spec: it rides with 05 in the next minor release.

Rollback before landing: drop the branch. After landing: revert the phase's commits, which land as any change does. Nothing here migrates data: a cache written by 1.7.0 is read unchanged. Whether everything that reads `run.json` passes over a field it does not know is confirmed by a test in phase 4's first slice, before `checked` is added.
