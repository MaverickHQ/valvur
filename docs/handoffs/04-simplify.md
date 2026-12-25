# Hand-off: 04-simplify

- **Branch:** `build/04-simplify`, made 2026-12-24 on `build/after-1.7.0` (`893e7ed`), which is `main` at `986769f` (1.7.0) and one test fix.
- **The spec:** [`.kiro/specs/04-simplify/`](../../.kiro/specs/04-simplify/).
- **The gate:** `./scripts/verify.sh`, with the build's own tools and cache: `PATH="$HOME/.cache/valvur-build/bin:$PATH" VALVUR_CACHE="$HOME/.cache/valvur-build" VALVUR_IMAGE=valvur:dev PYTHONDONTWRITEBYTECODE=1`. From the close of phase 1 it is started by `scripts/lane.sh gate`.
- **The base's count:** 3,077 passed, 4 skipped, 140 deselected, on a remote Linux arm64 machine on 2026-12-24, for this branch's tree at `e3915e1` (documents and two test fixes over 1.7.0). Task 1.2 took it again through the lane on 2026-12-24, for `7361c0e`, with nothing pushed: **3,097 passed, 4 skipped, 140 deselected** in 213 s, and all seven checks of `verify.sh` passed. The 20 more are phase 1's own: 7 for the hook, 11 for the lane, 2 for `init`'s help.
- **The workflow:** the builder (`tb`), from this spec on. The three specs before it (`valvur`, `self-healing-supply-chain`, `signal-and-adoption`) keep the format they were written in. The builder's own record (`.builder/`) is ignored by git and is in no history of this repository (open decision 11).
- **Numbering:** this spec's requirements start at 1, as each spec's do; its tasks are in the builder's form (`- [ ] 3. …`, `  - [ ] 3.2 …`), which `scripts/build_status.py` does not read, so the earlier specs' position is unchanged. Decisions carry on from D83 and ADRs from 0038. No earlier id is renumbered.
- **Nothing private is named here** (Requirement 7.4): no machine, account, private repository or path private to the maintainer, in a file or in a commit message. The search of D83p runs before every push.

Phase records are appended below as each phase closes.

## Build plan

Written 2026-12-24, before anything is built.

- **Where it runs:** in the session, on the one branch `build/04-simplify`. No worktrees: phases 3, 4 and 5 edit the same modules, and 3 and 5 both edit `cli.py`.
- **The phases, in order:** 0 the preflight (facts re-checked by commands; no commit) → 1 the hook, the lane → 2 the tests → 3 settings → 4 datasets → 5 commands, then the first push and the pull request → 6 the container suites and the workflows' one diff → 7 the image lane → 8 the guard. Each depends on the one before; nothing runs at once.
- **The gate:** `./scripts/verify.sh`, whole, as every phase closes. At the preflight it runs on the developer's machine, once, on the owner's word that the machine is free. From the close of phase 1 it is `scripts/lane.sh gate`, the same script on the remote machine, once the owner has accepted the changed command (task 1.4; open decision 14).
- **How long it takes:** the unit suite alone took 209 s on the remote Linux arm64 machine on 2026-12-24 (3,077 passed). Through the lane on that machine the suite took 213 s inside `verify.sh` (3,097 passed, 2026-12-24); the lane's whole time, with the clone and the fresh environment, is recorded when the builder first runs it (task 1.4). The builder allows the gate 1,200 s.
- **Gate scoping:** the full gate at every phase's end; no scoped gate. The container suites are not part of it: they run through `scripts/lane.sh run` at the end of phases 2 and 4, through `scripts/lane.sh image` in phase 7, and in CI from phase 5's push.
- **Locks:** one heavy run at a time on the remote machine (the gate, or a container run, never both). No heavy run on the developer's machine without the owner's word.
- **What the build may write:** the hook, `scripts/`, `tests/`, `src/valvur/`, `pyproject.toml`, `docs/CLI.md`, `docs/AIR-GAPPED.md`, `CHANGELOG.md`, `CONTEXT.md`, the two workflow files (after 6.2's approval only), this spec's task list, and `signal-and-adoption`'s task list for R52.3's mark. `.github/image-accepted.yaml` is not in the list.
- **The owner's steps:** the word that the machine is free, for the preflight; the changed gate command at 1.4; the workflows' diff at 6.2; the release gate. Group 8 also waits for 1.7.0 to be published.
- **What would change this plan** (each is parked and told to the owner, not worked around):
  - the gate through the lane takes over 900 s, or times out;
  - the remote machine cannot be reached when a phase is ready to close;
  - the passing count falls below the base's, other than by the tests 5.3 names;
  - a byte of `--help`, a Fingerprint, a tier or a Status moves outside Requirement 8.6's list;
  - the first slice of phase 4 finds a dataset with two fetch functions;
  - phase 52's R52.3 needs a job to gain a grant after all.

## ADR notes, for the owner at the release gate

Written on the fast track in place of a grill; each is a choice that later specs build on. **The owner kept all five as notes, 2026-12-25:** none becomes an ADR here.

**ADR note:** a dataset's place is the cache's to name (`cache.PLACES`), and its default source is stated once, in the place the dataset table points at; `datasets` stays in `infra` and `cache` never imports it. No table of fetch functions is built: each dataset already has one function that a scan and `update` both reach, and a test now holds that. A uniform interface over the six is 05's to design, if its bundle needs one (D83c, D83d). (stage 2, reworked twice at stage 4)

**ADR note:** `checked`, in a fetch's record, is the list of checks that fetch made on the path it took, from a fixed vocabulary; a signature is named only when this fetch verified one, so not from a static mirror, not without the verifying program, and not when the copy held was found current (D83e; open decision 12). (stage 4)

**ADR note:** a command is one module under `valvur/commands/` with `register`, called once, and `run(args, runner=None)`, and `cli.COMMANDS` names them in the order `--help` prints; a command is not discovered by scanning the package, and never imports `cli` (D83g). (stage 2, reworked at stage 4)

**ADR note:** the builder's gate was to be `./scripts/verify.sh` at the preflight and `scripts/lane.sh gate` from the close of phase 1, the same script run whole on a remote machine (D83q). As built, every phase closed on `./scripts/verify.sh` on the developer's machine and the lane ran the Linux measurements; the owner carried the change of gate to 05 on 2026-12-25 (task 1.4). (stage 4, as built at stage 8)

**ADR note:** the build is one branch and one phase at a time, with the full gate at each phase's end and no scoped gate; one heavy run at a time on the remote machine. (stage 5)

## For R53.9

Stale sentences found while this spec was written (2026-12-24). They are not this spec's to change: R53.9 in `signal-and-adoption` is the one pass over the documents, and takes them from here.

| where | what it says | what is so |
|---|---|---|
| `docs/RELEASING.md:95-102` | attestation cannot be rehearsed on a private repository | the repository is public, and `release.yml:326-332` attests in a rehearsal; check, then say what is so now |
| `docs/RELEASING.md:247-250` | the SBOMs are written by the syft of the Dockerfile's digest pin | read as differing from `release.yml:354-359`; not confirmed, so check before changing |
| `CLAUDE.md:200` and three `tasks.md` (`valvur:283`, `self-healing-supply-chain:1553`, `signal-and-adoption:2084`) | the release constraint suite "stays at 54 tests" | 54 is a floor (`tests/test_constraint_suite.py:31-33`); the suite holds 55, and a new constraint is welcome |
| `tests/test_scanner_timeout.py:3-5`, `tests/test_dockerfile_pins.py:3-4` | forty-eight constraint tests | as above |
| `CLAUDE.md`, the status line | 1.6.2 published, the Score 74.1 | 1.7.0 tagged 2026-12-24, the Score 76.8 |
| `CLAUDE.md`, section 9 | every phase ends with `chore(r<n>): close phase R<n>, …` | from this spec on, a phase built with the builder closes with `<NN>: phase <n>: <title>`, which the hook accepts (Requirement 11) |
| `docs/CLI.md:17` and `:122` | nine commands, and eight | this spec's Requirement 3.4 generates the count |
| the earlier specs' task lists and designs | name the machine the heavy lanes ran on, and its command | to be reworded to what the machine is, by the owner's rule of 2026-12-13 |

## Phase 1, as built (2026-12-24)

- **The hook** accepts a phase's closing subject (`04: phase 1: …`) beside Conventional Commits, and refuses the near misses.
- **`scripts/lane.sh gate` and `run`.** With no runner set they run here and say so. With `VALVUR_LANE_REMOTE` set, the tree travels as the commit of `origin/main` it stands on and one compressed binary patch (committed, uncommitted and untracked files; nothing git ignores), in pieces when it is too large for one command. There it is applied to the index of a fresh temporary folder, which is removed at the end. Nothing is pushed, committed or signed there. A runner carries back only so much, so the lane prints the command's last 40 lines (`VALVUR_LANE_TAIL`) and ends as the command ended.
- **Two things the design did not say, added in the build:** an `origin` given as `git@host:path` is read over https, since the remote machine holds no key; and the empty lines a runner closes with are dropped, so the gate's own last line is the lane's.
- **What the first remote run found:** five of the lane's own tests failed on Linux and passed on macOS. Linux's `mktemp` refuses a `TMPDIR` that is not there, and the stub gate named a SHA-256 program only macOS has. Both were in the tests; the script was not changed for them. This is the kind of failure the lane exists to find before a rehearsal does.
- **`init`'s help** is the thirteenth golden file, captured while `src/` was still 1.7.0's (`git diff 986769f -- src/` empty).
- **Waiting for the owner (task 1.4):** the builder's gate becomes `scripts/lane.sh gate`. Until that command is accepted the builder still records `./scripts/verify.sh`.

## Phase 1: the commit hook, and the gate's lane

2026-12-24. Commit `9ca32c3`. Gate `./scripts/verify.sh`: passed.

## Phase 2, as built (2026-12-24)

- **Suites.** `tests/suites.toml` gives each of the 358 test files one of three suites: 204 product, 132 pipeline, 22 documents. `conftest.py` marks from it, so `pytest -m pipeline` runs that suite alone. `scripts/check_tests.py` is the gate's new `suites` step (eight checks now), and fails a file in no list or in two.
- **Untracked files.** `tests/tracked.py` gives git's list (tracked or added, and still on the disk), with a glob. The tests that walked `docs/`, `.github/`, `tests/` and the specs read it. A folder a developer keeps under `docs/` no longer has to ignore itself. **One test was replaced, not kept:** `test_a_folder_that_ignores_itself_is_not_one_the_index_lists` held the rule this removes; `tests/test_untracked_files.py` holds the new one on a small repository.
- **Git.** A session fixture gives every test an empty global configuration and no system one, keeping only this repository as a safe directory.
- **The program and the containers.** `tests/beside.py` gives the `valvur` beside the interpreter. `tests/own_containers.py` asks the machine only about the containers one runtime object named.
- **The four calls** (Requirement 4.5) are refused by the same script, by reading each file's syntax tree. On the tree it found 67 uses, more than the design listed: **three more container tests listed every `valvur-` container** (`test_cancel_stops_the_queue.py`, `test_mcp_shutdown.py`, `test_scanner_timeout.py`). They now count by the owner label of the process that started the containers, or by their runtime object's own names. 26 walks of `src/`, `rules/` and `fuzz/` stay under `[[allowed]]`, each with its reason: what is installed, shipped or fuzzed is every file there, tracked or not.
- **Measured on the remote Linux arm64 machine, 2026-12-24, through `scripts/lane.sh run`, nothing pushed:**
  - the whole of `verify.sh` with `GIT_CONFIG_GLOBAL` set from outside to a configuration that signs with a key that is not there, renames the default branch and sets hooks that refuse every commit: all eight checks passed in 196 s, **3,127 passed, 4 skipped, 141 deselected** (3,097 at phase 1);
  - the container suites (`-m e2e`) on an image built there from this tree, while a second scan of another Workspace ran in a loop: **106 passed, 8 skipped** in 442 s; the other Workspace was scanned 405 times meanwhile, each ending 0.
- **A note for the design's readers:** the rule on walks follows a path of the repository by name through one file, and through a call to a function of that file. A path handed to a helper in another module is not followed.

## Phase 2: a test depends only on what it makes, and says what it exercises

2026-12-24. Commit `61dc292`. Gate `./scripts/verify.sh`: passed.

## Phase 3, as built (2026-12-24)

- **The table.** `settings.SETTINGS` holds one row for each of the 16 machine settings: key, variable, default, one line of meaning. Ten defaults are fixed strings. Six are worked out on the machine and carry a line saying how: the image, the cache's folder, the runtime, a scan's width, the update container's network, and the static mirror.
- **One addition to D83a's row:** a `retired` flag, so that `RETIRED` is a view of the table as D83b asks. `default(key)` returns an empty string for a default the machine works out, so `get(key) or default(key)` is always a string.
- **Five sources were written at their call sites** (Trivy's database, the index's repository, KEV, EPSS, OSV). They are now written in the table alone. The modules' constants (`egress.DEFAULT_DB_REPOSITORY`, `enrichment.KEV_URL`, `epss.URL`, `osv_offline.DEFAULT_URL`, `name_index.reader.DEFAULT_INDEX_REPOSITORY`) are views of it. A test reads every module's syntax tree and fails a second copy, or a read that falls back to anything but `settings.default`.
- **One deferred import went:** `fetching` no longer imports `enrichment`; `tests/fixtures/deferred-imports.txt` lost that name.
- **`valvur doctor --settings`** prints the report unchanged, then all 16 with the value in use and where it came from. `tests/fixtures/cli-help/doctor.txt` was re-recorded once: the flag in the usage line, and its entry.
- **The guides.** `docs/CLI.md` has a generated table of all 16. `docs/AIR-GAPPED.md` keeps its 11 rows in order; each opens with the table's line and the guide's own text follows. The guide's text was cut where it repeated that line, and nothing else was dropped.
- **`scripts/generate_docs.py --check` run by hand needs a package-name index in the cache**, as it did before this spec (its `protocol-paths` block asks an adapter for its command). The gate runs it as a test, which supplies one.
- **Measured on the remote Linux arm64 machine, 2026-12-24, through `scripts/lane.sh run`, nothing pushed:** all eight checks of `verify.sh` passed in 203 s, **3,138 passed, 4 skipped, 141 deselected**; `generate_docs.py --check` ended 0; `valvur doctor --settings` ended 0 and listed 16 lines, two from variables and 14 from defaults.

## Phase 3: every machine setting is described once

2026-12-24. Commit `63beace`. Gate `./scripts/verify.sh`: passed.

## Phase 4, as built (2026-12-24)

- **Nothing was rebuilt.** Each of the six datasets already had one fetch function that a scan and `valvur update` both reach. `tests/test_one_fetch_each.py` holds that, and what differs between the two callers in 1.7.0: their orders, that only `update` builds the index, that a refused signature stops a scan and is reported by `update`, that a scan asks for sizes first, that `update` ends when the database fails, `update`'s one lock for the index and the malicious list, and what each fetches when data is absent, stale or current.
- **The places.** `cache.PLACES` maps each dataset's key to its place under the cache's root, and `cache.place(key)` gives the path. Each row of `datasets.ALL` names the setting whose default is its source (`stated_by`) and reads `source` and `place` from the two tables. A test holds that no source is written twice and that no module joins the root to a place.
- **One defect of 1.7.0 fixed (4.3):** when the malicious list alone was due, a refused signature left `valvur update` as a traceback. It is now said, with the way round, and the update ends not ok. It is the fourth entry of Requirement 8.6, for `CHANGELOG.md` at group 8.
- **`checked`.** Every record under `network.fetched` gains `checked`, a list of words from `datasets.CHECKS`. The words are produced where the fetch is made: the index and the malicious list in the metadata they return (not kept in `metadata.json`), KEV, EPSS and the list's refresh as `datasets.Checked`, a tuple that is true whatever it holds, OSV in the records it already makes, the database from `adapters.trivy.db_checked()`, the image as `runtime`.
- **What each fetch checks, found by altering its source** (`tests/test_what_a_fetch_checks.py`, on the unchanged code first):

  | dataset | source | refused | taken |
  |---|---|---|---|
  | index | registry | a layer that does not hash to its digest; a file under the floor; a file out of order; an artifact that is not an index | |
  | index | static mirror | a file under the floor | a file altered at the same length; a file cut but still over the floor; a file out of order, which is written sorted |
  | malicious list | registry | a layer that does not hash to its digest; a file out of order | a file cut to one name: the list has no floor |
  | malicious list | static mirror | a file out of order | a file altered at the same length; a file cut, to any length |
  | KEV | its address | what is not JSON | |
  | EPSS | its address | what is not the gzip of the scores | |
  | OSV | its address | | whatever arrives |

- **The words, by dataset, source and condition**, as `docs/AIR-GAPPED.md` now gives them:

  | what is fetched | from | `checked` |
  |---|---|---|
  | the database | a registry | `tls`, `puller` |
  | the index | a registry | `signature`, `digests`, `count`, `order`, `format`, `tls` |
  | the index | a static mirror | `count`, `format`, `tls` |
  | the malicious list | a registry | `signature`, `digests`, `order`, `format`, `tls` |
  | the malicious list | a static mirror | `order`, `format`, `tls` |
  | KEV, EPSS | their addresses | `format`, `tls` |
  | OSV's databases | their address | `tls` |
  | the image | the container runtime | `runtime` |
  | over `http://`, or with the `_insecure` setting on | | the same, without `tls` |
  | from a registry, without the verifying program | | the same, without `signature` |
  | from a registry, the copy held already the published one | | `digests`, `format`, `tls`; the index adds `signature` when this fetch verified it |
  | KEV, not changed at its host | | `tls` |

- **Tests restated, by name.** `tests/test_epss_file.py::test_update_fetches_the_daily_file_into_the_host_cache` and `::test_epss_url_names_a_mirror` compared `refresh_epss`'s return with `True` by identity, and now compare it with the words it returns. `tests/test_published_index.py::test_an_index_cached_without_cosign_is_verified_once_cosign_appears` compared the returned metadata with the file whole, and now takes `checked` out first, since the file does not keep it. `tests/test_one_fetch_each.py::test_each_fetch_record_has_the_fields_1_7_0_writes` compared each record whole, and now holds 1.7.0's four fields and passes over a new one. Every test that patches `updating.refresh_*` passes untouched.
- **One deferred import was added:** `fetching` imports Trivy's adapter where it records the database's fetch; `tests/fixtures/deferred-imports.txt` holds it with its reason.
- **The cache's listing.** `valvur cache` has a row for OSV's databases: size, the oldest ecosystem's age, how many are held; absent, it says a scan fetches each ecosystem's database when it first needs it, with no size. `--clear` removes them. The malicious list stays in the index's row, so the total counts it once, and `doctor`'s cache line shows the same total. The age of an export is now read in `cache` (`export_age`), which `osv_offline` asks.
- **The guide.** `docs/AIR-GAPPED.md` said a static mirror "is verified by the digests of what it serves". No digest is compared. The sentence now names the two checks made, and a new section, *What each fetch checks*, holds the table. A test holds both to what the fetches say.
- **Measured on the remote Linux arm64 machine, 2026-12-24, through `scripts/lane.sh run`, nothing pushed:** all eight checks of `verify.sh` passed in 200 s, **3,175 passed, 4 skipped, 141 deselected**; `generate_docs.py --check` ended 0. A scan of a two-lockfile project on an empty cache, against the real sources, ended 0 with seven fetch records: the database `tls`, `puller`; the index `digests`, `count`, `order`, `format`, `tls`; the malicious list `digests`, `order`, `format`, `tls`; KEV and EPSS `format`, `tls`; OSV's databases for PyPI and npm `tls`. That machine has no `cosign`, and no record said `signature`. `valvur cache` then listed OSV's row (265.0 MB, 2 ecosystems) in a total of 2.41 GB, a second scan fetched nothing, and `--clear` said `cleared: database, index, kev, epss, osv, reuse`.
- **Two things that measurement found, neither changed here.** After `--clear` the cache still holds `image-inputs`, a memo of the image's digest by image id (`compat.py:134`): it is not a dataset, it is in no row, and 1.7.0 leaves it too. And with the cache on a memory-backed `/tmp`, Trivy fetched the database whole and then exited 1; the reason shown was the last 300 characters of its output, which was progress-bar text, so the cause was cut off. On disk the same fetch passed. Both go to the backlog.

## For 05

- **A static mirror compares no digest** (Requirement 9.3, measured 2026-12-24). Of a static mirror of the index valvur checks each file's count against a floor, and of the malicious list each file's order. A file altered at the same length is taken from either, and so is an index file cut but still over the floor. `05-across-the-gap` moves data across a gap as plain files, so its brief carries this as a requirement: what is imported is compared with a digest stated by its source, and a file that does not match is refused.
- **The builder's gate (task 1.4, carried here by the owner on 2026-12-25).** At 05's preflight the gate command becomes `scripts/lane.sh gate`, the owner accepts that exact command, and 05's first phase commit passes the gate through the lane. In 04 every phase closed on `./scripts/verify.sh` on the developer's machine.
- **The words 05's records use** are `datasets.CHECKS`; an import that compares digests says `digests`, and says `signature` only if it verifies one.

## Phase 4: each dataset is described once

2026-12-24. Commit `2529ead`. Gate `./scripts/verify.sh`: passed.

## Phase 5, as built (2026-12-24)

- **Ten modules.** Each command is a module under `src/valvur/commands/`: `scan`, `update`, `read` (which serves `findings`, `status` and the old name `explain`), `doctor`, `gate`, `cache`, `suppress`, `init`, `check`, `mcp`. Each has `NAMES`, `register(subparsers)` and `run(args, runner=None)`. `cli.py` was 869 lines and is 54: `MODULES` in the order `--help` prints, `COMMANDS` from each module's names, `build_parser`, `main`. One commit a module; the text of `--help` is the same byte for byte after each.
- **What two commands share** is in `commands/_shared.py`: the `path` argument's type, and the printing and pruning of the cache, which `update` and `cache` both use. The interrupt handler and the two warnings for stale data are `scan`'s alone and live in `scan.py`; the Suppression's block is `suppress.run` itself. The design placed those in `_shared`; the task list's rule, that only what two commands share goes there, is the one followed.
- **One addition to D83g:** a module may have `UNLISTED`, the names that parse but are not in the usage line (`explain`, `cache`, `mcp`). `cli.LISTED` is the rest, and the usage line and the guide's list are both built from it, so `docs/CLI.md` states one number of commands. Its hand-written sentence, which said eight and had missed `check`, no longer counts them.
- **The five wrappers are gone** (`_database_needs_refresh`, `_name_index_needs_refresh`, `_refresh_name_index`, `_ensure_image_for_update`, `_refresh_kev`). Each test that called one calls the function in `updating` it wrapped. **No test was deleted**: none had the wrapper as its only subject. Two tests patched a wrapper that no command called, so their patch changed nothing; both now patch the function in `updating` (`tests/test_seven_commands.py::test_update_prunes_and_clears_without_fetching`, and the update test at `tests/test_index_staleness.py:257`).
- **Tests that reached into `cli` and now reach the module:** `test_scanner_timeout.py`, `test_constraints_interruption.py` (the interrupt handler, `scan.stop_on_interrupt`), `test_staleness.py`, `test_index_staleness.py` (the two warnings), `test_summary_order.py` (`suppress.run`), `test_sizes_and_kev.py`, `test_seven_commands.py` (`_shared.print_cache`, `_shared.prune_cache`).
- **`tests/test_not_cuttable.py`** lists the files that may start a scan. The CLI's entry was `cli.py` and is `commands/scan.py`: the same one place under its new name, and no file is added.
- **The layers' file** names `valvur.commands`, `valvur.commands._shared` and the ten modules under `surfaces`; `tests/fixtures/deferred-imports.txt` moved `cli`'s lines to the modules that now hold them. No command imports `cli`, and a test holds that.
- **The count against the base's:** 3,180 passed on the remote machine against 1.2's 3,097; no test was deleted in this phase.
- **Measured on the remote Linux arm64 machine, 2026-12-24, through `scripts/lane.sh run`, nothing pushed:** all eight checks of `verify.sh` passed in 200 s, **3,180 passed, 4 skipped, 141 deselected**; `generate_docs.py --check` ended 0; the image built from this tree; the container suites (`-m e2e`) **106 passed, 8 skipped** in 439 s; then `scan`, `gate`, `status`, `check` and `--help` each ran from the terminal and ended 0.
- **The search before the push (5.5):** the 13 terms of the private-terms file, over every line `git diff origin/main...HEAD` adds and every commit message on the branch. One line was found, and it named nothing: the pattern `tests/test_lane.py` uses to hold that the lane's script holds no home folder's path. It is now written in two pieces, and the search finds no line and no message. The push and the pull request follow this commit; the required checks' result is recorded with phase 6.

## Phase 5: a command is one module

2026-12-24. Commit `cf7e9f6`. Gate `./scripts/verify.sh`: passed.

## Phases 6 to 8, as far as built (2026-12-25)

Written before phase 6 can close: its workflow diff waits for the owner (6.2). What does not need that diff is built and committed.

- **6.1, the script.** `scripts/container_suites.sh <python> [--timing]` starts the constraint files, then every other test marked `e2e`, then with `--timing` the timing tests: three runs at most, each `-m pytest -q -rP`, the interpreter named by its path and its folder never put on the `PATH`. The selections collect 61, 103 and 27 tests, and no test is in two.
- **One setting changed with it.** pytest kept every test's folder from its last three sessions, and the script starts three: after one call on a remote Linux arm64 machine, 7.5 GB stood under its temporary folder, which is memory there, and the next call's suites ended with no room to write a fixture. `pyproject.toml` now sets `tmp_path_retention_policy = "failed"`: a failed test's folder is kept and no other. Held by `test_a_passed_tests_folder_is_not_kept_and_a_failed_ones_is`.
- **6.2, the diff, prepared and not committed.** It is one patch over `ci.yml` and `release.yml`, kept outside the repository until the owner approves it in words; the tree holds none of it. What it does, and no more:
  - `ci.yml`: the end-to-end job calls `scripts/container_suites.sh .venv/bin/python --timing` in place of its own `pytest` line.
  - `release.yml`, the artifact job: `scripts/container_suites.sh "$VENV/bin/python"` in place of its two `pytest` lines.
  - `release.yml`, R52.3 by option (b): `stage` attests the four SBOMs with cosign on the digest it signed; `artifact` verifies each type by the run's own identity and holds each file to be what was attested; `notes` writes the VEX document with `scripts/image_vex.py`, reads it back, and uploads it when there is one; `promote` attests the document when there is one, before the re-tag, and attaches it. `notes` now needs `stage` too, for the digest. No job's grants change.
  - `release.yml` line 157: the licence check is called without the base image's name, as CI calls it.
- **A script the diff calls, not in the design:** `scripts/attested.py`. `cosign verify-attestation` holds the signer and passes any attestation of the type. The script reads the envelopes cosign prints and holds each file given to be the predicate of one about the digest, so the SBOM a release attaches is the SBOM that was attested. It waits with the diff, and so do its tests.
- **The tests that go in with the diff** (6.3) are written and wait with it: `tests/test_attested.py` (6), `tests/test_release_evidence.py` (6, in its own file: the constraint suite stays at 54), two in `tests/test_container_suites.py`, `test_line_157s_entry_is_gone_from_the_moving_target_list`, and three pins restated (`test_timing_marked.py`, `test_release_notes_job.py`, the moving-target list's entry removed). Without the diff 11 of them fail; with it the whole unit suite passes (3,202 on 2026-12-25, before 8.1 and the two fixes).
- **What was measured on the diff, 2026-12-25, on a remote Linux arm64 machine:** zizmor at the auditor persona finds 12 on the two workflows before it and 12 after, the same by rule, severity and file (`concurrency-limits` 1, `self-repository` 4, `template-injection` 7), so the diff adds none; R52.3's behaviour 5 says *nothing*, and those 12 stood before it. With the diff applied the five steps of the image lane passed, the scan of valvur by itself among them.
- **What only the rehearsal can show (6.4):** that cosign attests predicates of this size (the 1.6.2 SBOMs are 1.9 MB and 3.2 MB each), and that what `cosign verify-attestation` prints is what `scripts/attested.py` reads. Both fail in `artifact` or before it, ahead of the brake. `promote`'s attestation of the document is not rehearsed, since a rehearsal is cancelled at the brake; it runs first in `promote`, before the re-tag, and only when there is a document, which the image has not had since 1.6.1.
- **`.github/image-accepted.yaml` needs no change** for this. Its header names four fields; `scripts/image_vex.py` also reads an optional `justification`. Adding that to the header's comment is the owner's, whenever they next write an entry.
- **7.1, the image lane.** `scripts/lane.sh image` starts `scripts/image_lane.sh`. **The order differs from the task's:** the build runs first and the data second, because `valvur update` needs an image to fetch the database with. The data still comes before the image gate. A failed step is named with how it ended and its last lines; the three checks run whatever the others found; after a failed build or refresh they are not run and say which step they waited for.
- **One defect found by its first run and fixed:** it mounted `$VALVUR_CACHE/trivy`, one folder too high. `VALVUR_CACHE` names the folder whose `valvur` folder is the cache. The image gate ended 1 on a database that was there.
- **Its five lines, 2026-12-25, on a remote Linux arm64 machine, for this branch at `80fd26e` with the workflow diff applied:**

  ```
  image lane: the build: passed in 2 s
  image lane: the data: passed in 2 s
  image lane: the image gate: passed in 1 s
  image lane: valvur's scan of itself: passed in 14 s
  image lane: the container suites: passed in 422 s
  ```

  The build and the data were current from the run before it. The script was started through `scripts/lane.sh run`; the run by `scripts/lane.sh image` itself is phase 7's, once phase 6 has closed.
- **8.1, the comparison.** `scripts/same_findings.py --released <version> --workspaces <dir>`. A Finding's tier is read as active or inventory (ADR-0033), which is what `findings.json` holds of it. Three things the design did not say: it ends 2, not 1, when nothing could be compared (the release is not on PyPI, or the set is empty); a side that wrote no result is a difference; and if the tree's scan fetched anything after the published valvur scanned, the two read different data and that Workspace counts as a difference.
- **A lesson for whoever runs the lane:** do not edit `scripts/lane.sh` while a lane is running. The shell reads a script as it goes, and a run that came back to a changed file printed nonsense and lost its result.
- **Still waiting when this was written:** the first push and the pull request (5.5) for the owner's push; 6.2 for the owner's word; 8.2 for 1.7.0 to be published. All three came on 2026-12-25; the next section has them.

## 2026-12-25: the push, the approval, 1.7.0 published, and what was measured then

- **5.5, the pull request.** The owner pushed the branch; the search (13 terms) found no line and no message over 61 commits, and none in the pull request's text. Pull request #352 was opened as a draft. On `c2d4434` every check passed (CI run 51746892231), the eight required ones among them.
- **6.2, the approval.** The owner read the diff whole and answered "approved".
- **6.3, committed as approved** (`284a2f1`). The committed diff of the two workflows is byte for byte the approved one: the two were compared with their `index` lines left out, and did not differ. Unit gate: 3,217 passed, 3 skipped, 141 deselected. On `c2d4434` the pull request's end-to-end jobs passed on both architectures, started through `scripts/container_suites.sh` with `--timing`: 11 min 18 s on amd64 and 10 min 21 s on arm64.
- **1.7.0 was published** on 2026-12-25 (release run 51603143043): the GitHub release, PyPI, and the image's tags `1.7.0` and `latest` on one digest.
- **6.4, the first rehearsal** (run 51747359478, on `c2d4434`) **failed before the brake, and showed what it was for:**
  - `stage` attested the four SBOMs, so cosign takes predicates of this size.
  - `artifact` verified both types on both architectures, and `scripts/attested.py` read what `cosign verify-attestation` prints and held each file.
  - The container suites passed through the script on both architectures.
  - **The self-scan gate failed on both.** The diff downloaded the SBOMs into `sbom/` in the checkout, and the scan read the image's components as the tree's own. The fix downloads them under the runner's temporary folder; a test holds that nothing `artifact` downloads lands in the tree it scans. `notes` was not reached, so the document's writing waits for the second rehearsal.
- **7.1, by `scripts/lane.sh image` itself**, on a remote Linux arm64 machine, for the branch at `a561930`:

  ```
  image lane: the build: passed in 1 s
  image lane: the data: passed in 22 s
  image lane: the image gate: passed in 1 s
  image lane: valvur's scan of itself: passed in 14 s
  image lane: the container suites: passed in 468 s
  ```

- **8.2, the three measurements**, the same day and machine, through `scripts/lane.sh run`, for the branch at `a561930` (its code is `c2d4434`'s) against 1.7.0 as published. Each ended 0; its last line:
  - `scripts/eval.py --compare tests/eval/baseline.json --exact`, in 334 s: ``Package reality through `check_package`: **100.0**``. With `--exact` it ends 0 only when every track is measured and equals its baseline.
  - `scripts/same_output.py --released ghcr.io/maverickhq/valvur:1.7.0 --new valvur:dev`, in 47 s: `6 Scanners give one output from both images: checkov, opengrep, osv-scanner, syft, trivy, zizmor`.
  - `scripts/same_findings.py --released 1.7.0` over the acceptance set's eight Workspaces, in 277 s: `same findings: 8 Workspaces, valvur 1.7.0 and this tree report the same`. The eight held 2, 137, 2, 4, 72, 16, 4 and 2 Fingerprints, the same from both.
- **8.3, the acceptance set** on the branch at `c2d4434` (run 51756059344, 2026-12-25): `eight repositories and four probes` passed, and so did the published image's scan and the watchdog.

## Phase 6, as built (2026-12-25)

- **The first rehearsal failed, and what it found.** Run 51747359478 on `c2d4434`: `stage` attested the four SBOMs, `artifact` verified them, and the container suites passed through the script, on both architectures. Then the self-scan gate failed on both. The 6.2 diff downloaded the SBOMs into `sbom/` inside the checkout, and the scan read the image's components (Go's standard library, Trivy, Syft) as the tree's own dependencies.
- **The fix, approved by the owner in words on 2026-12-25** (`aa4a35f`): two lines of `release.yml`, so the SBOMs go under the runner's temporary folder. `test_artifact_puts_nothing_it_downloads_into_the_tree_its_self_scan_reads` holds every download of the `artifact` job to `dist`, which git ignores, or that folder. Seen red without the fix.
- **The second rehearsal, run 51760296341 on `aa4a35f`, cancelled at the brake.** Every job before `promote` passed: the tag check, both builds, `stage`, `artifact` on amd64 and arm64, `notes`.
  - `stage` attested four files on `sha256:39d0b8d1…8c09c0`: the CycloneDX and SPDX SBOMs of `1.7.0.dev80` for each architecture, 1.8 MB and 3.1 MB each. cosign takes predicates of that size.
  - `artifact` verified both types by the run's identity, and `scripts/attested.py` printed four lines of `attested:` on each architecture. What cosign prints is what the script reads.
  - The suites through the script: 60 passed and 1 skipped, then 95 passed and 8 skipped (318 s on arm64, 421 s on amd64). 1.7.0's own release run had 105 passed in the second: its `-m e2e` line ran the constraint files' tests marked `e2e` a second time, and the script runs each test once.
  - The self-scan gate passed on both.
  - `notes` wrote `valvur-1.7.0.dev80.openvex.json`, 6 statements about the digest, one for each row of *What this image does not fix*, read it back and uploaded it.
- **Not proven by a rehearsal:** `promote`'s attestation of the document and its attachment to the release. They run after the brake, at the next promotion.
- **The pull request's checks on `aa4a35f`** all passed, the end-to-end jobs on both architectures among them (10 m 12 s and 8 m 48 s).
- **zizmor at the auditor persona, measured again at `aa4a35f`** on a remote Linux arm64 machine: 12 on `main`'s two workflows and 12 on the branch's, the same by rule, severity and file. R52.3's status says so in place of *nothing*.
- **R52.3 is marked done** in `signal-and-adoption/tasks.md` with the run named.
- **Task 1.4, the gate's new command,** was the owner's and still open when this was written. The owner carried it to 05 on 2026-12-25: see *For 05*.

## Phase 7, as built (2026-12-25)

- `scripts/lane.sh image` ran on a remote Linux arm64 machine for this branch at `a561930`: the five lines are in the section of 2026-12-25 above, all passed.
- The same five steps ran again at `aa4a35f`, started through `scripts/lane.sh run`: the build 4 s, the data 3 s, the image gate 2 s, valvur's scan of itself 16 s, the container suites 432 s, all passed.

## Phase 8, as built (2026-12-25)

- 8.1 to 8.3 are in the two sections above: the comparison script, the three measurements against 1.7.0 at `a561930`, the acceptance set on the branch, the contracts' empty diff, and the six changes listed in `CHANGELOG.md`.
- **Measured again by the release gate's third scan,** at the commit the gate record names: the Score held exactly to the baseline, `same_output.py` and `same_findings.py` against 1.7.0, one command that ends 0 only if all three do. The builder keeps a passing scan's result and not its output, so the figures written down are those of `a561930`, in the section of 2026-12-25 above.

## The six changes to valvur's output (Requirement 8.6)

valvur's output differs from 1.7.0's in these six places and no other. Each is in `CHANGELOG.md` under *Unreleased*.

| | what changed | requirement | held by |
|---|---|---|---|
| 1 | the cache's listing (`valvur update --prune` and `--clear`, and the old name `valvur cache`) has a row for OSV's databases; the total, and `valvur doctor`'s cache line, count them | 2.4 | `tests/test_gate_cache.py::test_the_listing_has_a_row_for_osvs_databases_and_keeps_reuses`, `::test_an_absent_osv_row_says_when_it_is_fetched`, `::test_osvs_row_gives_the_oldest_ecosystems_age_and_how_many_are_held`, `::test_the_total_counts_the_malicious_list_once` |
| 2 | `valvur update --clear` removes OSV's databases, and so does the old name `valvur cache --clear` | 2.5 | `tests/test_gate_cache.py::test_clearing_leaves_no_dataset_behind_and_still_clears_reuse` |
| 3 | each record under `network.fetched` in `run.json` gains `checked` | 2.6 | `tests/test_what_a_fetch_checks.py::test_every_fetch_record_carries_the_checks_its_fetch_made`, `::test_osvs_records_gain_the_field_where_they_are_made`; the four fields 1.7.0 writes by `tests/test_one_fetch_each.py::test_each_fetch_record_has_the_fields_1_7_0_writes` |
| 4 | `valvur update` reports a refused signature on the malicious list, where it raised | 2.8 | `tests/test_one_fetch_each.py::test_update_reports_a_refused_malicious_signature_and_ends_not_ok` |
| 5 | `valvur doctor` gains `--settings`; its `--help` gains the flag and its entry | 1.3 | `tests/test_doctor.py::test_doctor_settings_lists_all_sixteen_with_value_and_source`; the golden file `tests/fixtures/cli-help/doctor.txt` |
| 6 | `docs/CLI.md` lists all 16 settings; `docs/AIR-GAPPED.md` keeps its 11 rows and names the checks a fetch makes, not digests | 1.4, 3.4, 9.2 | `tests/test_generated_docs.py::test_the_cli_guide_lists_all_sixteen_settings`, `::test_the_air_gapped_table_names_what_it_named_with_its_own_text`, `::test_the_cli_guide_counts_the_commands_once_from_the_table`; `tests/test_what_a_fetch_checks.py::test_the_guide_names_those_checks_and_no_other` |

**The contracts' files** (Requirement 8.5), 2026-12-25, at `c2d4434`: `git diff 986769f -- tests/eval/baseline.json docs/PROTOCOL.md tests/test_contract.py tests/test_reply_schema.py` prints nothing.

## Phase 6: CI and the release run the container suites one way

2026-12-25. Commit `401fcb3`. Gate `./scripts/verify.sh`: passed.

## Phase 7: the image lane

2026-12-25. Commit `e0492db`. Gate `./scripts/verify.sh`: passed.

## Phase 8: nothing a scan reports has changed

2026-12-25. Commit `8218279`. Gate `./scripts/verify.sh`: passed.
