# Requirements: 04, simplify

**Status:** drafted 2026-12-24 from the owner's brief of that day and from what was read in the tree at `986769f` (1.7.0). The owner settled nine open decisions that day, four more after the plan review (10 to 13), and one after the second (14). Reviewed three times by fresh eyes on 2026-12-24: the requirements (19 findings), the whole plan (27), and the reworked plan (16); each finding's answer is in the builder's record. The second review rewrote Requirement 2, withdrew Requirement 7's three criteria on private tooling to the maintainer's own backlog, and added criteria 2.8, 2.9, 7.4 and 8.7. The third found that the six datasets already share their fetch (2.2 is now held, not built), widened 2.9 to every path, and corrected 10.1 and 10.2 to the decision of 2026-11-24 as it is recorded.

## Introduction

Three feature specs follow this one (`05-across-the-gap`, `06-evidence`, `07-measured-field`). Each adds commands, settings or a new use of the datasets. Read on 2026-12-24, the places they would edit hold the same fact in more than one place, and the tests around them depend on the machine they run on. This spec removes that first, so each later spec edits one place and its tests fail only for its own faults.

It changes nothing a scan reports. The Score, the Findings, their Fingerprints and tiers, each Workspace's Status and every contract (protocol 2, `fp_version` 1, the findings schema 1, the reply schema 2) are the same after it as before. Requirement 8 is the measurement that says so, and its criterion 6 lists the six places where output does change, each on purpose.

The owner asked for the solution to be simpler in five respects: architecture, build, test, deploy, run. Each requirement names the respect it serves.

- **In scope:**
  - the machine settings described in one table (architecture, run);
  - each dataset described in one table that fetching, updating, the cache and the doctor all read (architecture);
  - each command in its own module (architecture);
  - tests that depend only on what they make (test);
  - the tests named by what they exercise (test);
  - the container suites run one way by CI and by the release (test, deploy);
  - one command for each lane, on this machine or on a remote Linux machine (build);
  - the air-gapped guide's sentence on what a static mirror is checked against, made true (run);
  - `release.yml`'s three waiting edits in one diff and one rehearsal: the shared script, R52.3 of `signal-and-adoption`, and line 157's argument (deploy);
  - the commit hook and the builder's phase commit, made to agree (build).
- **Out of scope:**
  - Protocol 3, and host, image and rules versioned apart: the backlog's 2.0. They move a contract before there is a first user.
  - Fewer image builds in `ci.yml`. It builds three times with `--no-cache` (`ci.yml:111`, `:404`), on purpose: the comparison of two builds of one tree needs two that share nothing. No saving was found that keeps it.
  - A scheduled rehearsal. `refresh.yml` already rehearses `main` on the first Monday of each month.
  - Stale sentences in `docs/RELEASING.md`, `CLAUDE.md` and three test docstrings, found in this reading. They go to R53.9 in `signal-and-adoption`, the one pass over the documents, and are listed with file and line in `docs/handoffs/04-simplify.md`, section *For R53.9*.
  - The heal's workflows and `release.yml`'s changes for it (R44 to R47): they wait for the owner's keys and settings.
  - The maintainer's landing script and the remote machine's upkeep. They are private tooling (the owner's rule of 2026-12-13), and are built from the maintainer's own backlog, where decision 9's answer is recorded.
  - Any new command, setting or dataset: those are 05's and 06's.
- **The brief:** the owner's messages of 2026-12-24 ("simplify the solution from a 1/ architecture, 2/ build, 3/ test, 4/ deploy and 5/ run point of view"; "agree, lets go with your recommendations"), and the maintainer's own analysis and backlog of that day, which are kept outside this repository.
- **Builds on**, found 2026-12-24:
  - `src/valvur/settings.py:28-47`: `ENVIRONMENT` names 16 machine settings and their variables. Defaults sit at the call sites; no description is held.
  - `src/valvur/datasets.py:54-130`: `Dataset` and `ALL` hold six datasets' titles, thresholds, mirror setting and age reader. Fetching is separate: `fetching.ensure_data` for a scan, `updating.run` for `valvur update`.
  - `src/valvur/cli.py`: 861 lines; `build_parser` is 269 of them and registers every command; `tests/test_cli_help_golden.py` holds `--help` byte for byte for every command but `init`, which has no golden file.
  - `scripts/generate_docs.py:218-262` generates the settings table in `docs/AIR-GAPPED.md` for 11 of the 16.
  - `scripts/same_output.py` compares two images' output on one day's data, for each Scanner it holds a recipe for.
  - A remote Linux arm64 machine runs the heavy lanes (the image, the container suites, the Score). It is the maintainer's, and nothing in this repository names it: a lane reaches it through a command the developer sets.
  - The unit gate passed 3,076 tests on that machine on 2026-12-24, on `986769f` with `893e7ed`'s one test.
  - 1.7.0 was tagged on 2026-12-24; its release was waiting at the brake when this was written, so the preflight checks that it is published before anything compares with it.
  - 351 test files; 132 import nothing from `valvur`.

## Glossary additions

| term | meaning |
|---|---|
| Machine setting | A value an operator sets for one machine, by a variable or in the user's `config.toml`, as distinct from the project's committed `.security-scan.toml`. |
| Lane | One way the checks are run: on the developer's machine, on a remote Linux machine, in CI, in the release. |

## Requirements

### Requirement 1: Every machine setting is described once

**User story:** As an operator behind a wall, I want one list of every setting, its default and what it does, so that I can configure a machine without reading the source. *(architecture, run)*

1. THE settings table SHALL hold, for each of the 16 machine settings, its name, its variable, its default and one line saying what it does; where the default is worked out on the machine (the cache's folder, the runtime found, the image of this version) the table SHALL say how in one line.
2. WHEN a machine setting is read anywhere in `src/valvur` THE default it falls back to SHALL be the table's.
3. WHEN `valvur doctor --settings` runs THE report SHALL show every machine setting with its effective value and where the value came from: the variable, the user's file, or the default.
4. THE settings table in `docs/AIR-GAPPED.md` SHALL be generated from the table and name the settings that say where data comes from and whether it is fetched, as it does today, each with the guide's own longer text beside the table's one line; a table new to `docs/CLI.md` SHALL be generated from it and name all 16.
5. WHEN a retired variable is set THE setting SHALL still take effect and the one warning SHALL still be printed, as in 1.7.0.

### Requirement 2: Each dataset is described once

**User story:** As a maintainer adding a way to carry the data across a gap, I want every dataset's source, place in the cache, fetch and check in one table, so that a new use of the data is a loop over it and not a seventh code path. *(architecture)*

1. THE dataset table SHALL name, for each of the six datasets, its place under the host cache and where its default source is stated, and no default source SHALL be written in two places.
2. WHEN a scan fetches a dataset and WHEN `valvur update` fetches it from the same source THE request made, the check of what arrives and the place it is written SHALL be the same, through one function for that dataset. *(Read in 1.7.0 on 2026-12-24: each of the six already has one such function. A test holds it from here on; nothing is rebuilt.)*
3. THE order, the conditions and the outcomes of a scan's fetches and of `valvur update`'s SHALL be what 1.7.0's are, each difference between the two held by a test written before any code moves; the one exception is 2.8.
4. WHEN the cache is listed THE listing SHALL have a row for every place under the host cache that holds a dataset, OSV's databases among them, beside the rows 1.7.0 has, and the total SHALL count each file once: the malicious list lies under the package-name index's folder and is counted in that row. *(1.7.0 has no row for OSV's databases.)*
5. WHEN the cache is cleared THE cache SHALL hold no dataset in the table afterwards, and what 1.7.0 clears SHALL still be cleared. *(1.7.0 leaves `osv/`.)*
6. WHEN a scan fetches a dataset THE record of the fetch in `run.json` SHALL carry the four fields 1.7.0 writes (`what`, `source`, `size_mb`, `seconds`) and one new field, `checked`: the list of checks that were made on what arrived, on the path this fetch took.
7. THE record of a fetch SHALL lose no field and change no field's meaning: `size_mb` is null where 1.7.0 writes null, the package-name index's record keeps `signature`, and what `valvur update` returns is unchanged but for 2.8.
8. WHEN `valvur update` refreshes the malicious list alone and its signature is refused THE update SHALL report the refusal and end not ok, as it does for the package-name index's. *(1.7.0 raises an error there.)*
9. THE `checked` of a record SHALL name no check that was not made, on every path a fetch can take: a signature is named only when this fetch verified one, so not from a static mirror, not when the verifying program is absent, and not when the copy held was found current and nothing was verified again; a connection is called encrypted only when it was.

### Requirement 3: A command is one module

**User story:** As a maintainer adding a command, I want to add one module and one line, so that two specs adding commands do not edit the same 269-line function. *(architecture)*

1. THE output of `valvur --help` and of each command's `--help` SHALL be byte for byte what 1.7.0 prints, `init`'s included, captured from 1.7.0 before any code moves; the one exception is the entry for `--settings` in `valvur doctor --help` (Requirement 1.3).
2. THE parser and the handler of each command SHALL live in one module of that command's own, and the entry module SHALL hold the table of commands and no command's logic.
3. THE five functions in `cli.py` that nothing in `src/valvur` calls SHALL be gone, and the tests that called them SHALL exercise the code those functions wrapped.
4. THE count and the list of commands in `docs/CLI.md` SHALL be generated, so that the page states one number. *(It states nine at line 17 and eight at line 122.)*

### Requirement 4: A test depends only on what it makes

**User story:** As a developer, I want a red test to mean the change is wrong, so that I do not spend a release rehearsal finding out it was the machine. *(test)*

1. WHEN untracked files or folders lie under `docs/`, `tests/` or `.github/` THE unit suite's result SHALL be what it is without them; an untracked `tests/test_*.py` is the exception, since it is a test and is run.
2. WHEN the developer's own git configuration signs commits, names another default branch or sets hooks THE unit suite's result SHALL be what it is without that configuration.
3. WHEN a test runs `valvur` as a program THE program SHALL be the one beside the interpreter running the test, whatever the `PATH`.
4. WHEN another Scan Run is in progress on the same machine THE container suite's result SHALL be what it is without it.
5. THE gate SHALL fail a test file that calls `tempfile.gettempdir()`, that lists containers or volumes with no filter, or with a filter whose value is a fixed string every Scan Run shares, that calls `iterdir`, `glob` or `rglob` on a folder of the repository, or that starts `valvur` by its bare name, unless the file is in a list kept beside the check, each entry with its reason.

### Requirement 5: The tests are named by what they exercise

**User story:** As a developer reading a red run, I want to know from the test's name whether the product, the pipeline or a document failed, so that I look in the right place first. *(test)*

1. THE gate SHALL assign every test file to exactly one of three suites: product, pipeline (workflows, repository scripts, the image's inputs) and documents.
2. IF a test file belongs to none or to more than one THEN THE gate SHALL fail and name the file.
3. WHEN `scripts/verify.sh` runs THE three suites SHALL all run, and the number of tests that pass SHALL be no fewer than the preflight records for the spec's base, with the commit and the machine it was counted on.
4. WHEN one suite is asked for by name THE run SHALL hold that suite's tests and no other's.

### Requirement 6: CI and the release run the container suites one way

**User story:** As the owner on the day of a release, I want a test that would fail in the release to have failed in CI first, so that a rehearsal finds nothing CI could have found. *(test, deploy)*

1. THE container suites SHALL be started by one script that `ci.yml`'s end-to-end job and `release.yml`'s artifact job both call, differing in three named inputs and nothing else: the interpreter, the image, and whether the timing tests run (they do in CI and do not in the release, by decision 5).
2. WHEN `ci.yml`'s end-to-end job runs THE suites SHALL run with the interpreter's folder off the `PATH`, as the release runs them.
3. WHEN the artifact job runs THE constraint tests SHALL each run once. *(In 1.7.0, 11 of them run twice: `release.yml:611`, then `:612`.)*
4. THE change to `release.yml` SHALL be shown to the owner as a diff and approved by the owner before it is committed.
5. WHEN the script or `release.yml` has changed THE release SHALL be rehearsed on the branch before the branch lands, and the rehearsal SHALL reach the brake.

### Requirement 7: One command for each lane

**User story:** As a developer, I want one command for the unit gate and one for the image's checks, on my machine or on a remote one, so that nobody types a path from memory. *(build, run)*

1. WHEN `scripts/lane.sh gate` runs and a remote runner is set THE unit gate, `scripts/verify.sh` itself, SHALL run there on the tree as it is, whether or not its head is on the remote repository.
2. WHEN `scripts/lane.sh image` runs THE lane SHALL refresh the data, build the image, run the image gate, the scan of valvur by itself and the container suites, and print one line for each with its result.
3. IF no remote runner is set THEN `scripts/lane.sh` SHALL run the same steps on the machine it is on, and say so in its first line.
4. THE remote runner SHALL be named by one variable the developer sets, a command that runs its argument on the remote machine, and nothing in this repository SHALL name a machine, an account, a private repository or a path private to the maintainer.

The criteria this requirement first had for the remote machine's upkeep, for the landing script and for its tag were withdrawn on 2026-12-24, before the plan was approved: they are the maintainer's private tooling, built from the maintainer's own backlog (open decisions 9 and 10).

### Requirement 8: Nothing a scan reports has changed

**User story:** As the owner, I want a measurement that this spec changed no result, so that it can land without a new baseline. *(the guard on all of the above)*

1. WHEN `scripts/eval.py --compare tests/eval/baseline.json --exact` runs on the spec's head, on Linux, THE Score and every track SHALL equal the baseline's.
2. WHEN `scripts/same_output.py` compares the 1.7.0 image with the image of the spec's head THE two SHALL give one output from each Scanner the script holds a recipe for.
3. WHEN valvur 1.7.0 as published and the spec's head each scan the acceptance set's Workspaces on one day's data THE Fingerprints, each Finding's tier and each Workspace's Status SHALL be the same from both.
4. WHEN the acceptance set runs on the spec's head THE eight repositories and four probes SHALL pass.
5. THE files `tests/eval/baseline.json` and `docs/PROTOCOL.md` SHALL be unchanged by this spec, and the tests that hold the contracts' versions (`tests/test_contract.py`, `tests/test_reply_schema.py`) SHALL pass with no line of them changed.
6. THE output of valvur SHALL differ from 1.7.0's in these six places and no other: the cache listing and the doctor's cache line gain OSV's databases (2.4); clearing the cache removes them (2.5); each record of a fetch in `run.json` gains `checked` (2.6); `valvur update` reports a refused signature on the malicious list where it raised (2.8); `valvur doctor` gains `--settings`, and its `--help` the flag in the usage line and its entry (1.3); `docs/CLI.md` and `docs/AIR-GAPPED.md` change as 1.4, 3.4 and 9.2 say.
7. WHEN anything compares with 1.7.0 THE 1.7.0 used SHALL be the published one; IF it is not yet published THEN the comparison SHALL wait, and say what it waits for.

### Requirement 9: The air-gapped guide says what a mirror is checked against

**User story:** As an operator choosing how to mirror the data, I want the guide's sentence on what is verified to be what the code does, so that I do not rely on a check that is not made. *(run; from open decision 6)*

1. WHEN a static mirror named by `name_index_url` serves the package-name index, and separately the malicious list, each in four forms (one entry altered at the same length, the file cut to just under its minimum count, the file cut but still over it, the file out of order) THE tests SHALL record what valvur does with each of the eight: accepts it, or refuses it and why.
2. THE sentence in `docs/AIR-GAPPED.md` on what a static mirror is verified by SHALL name the checks that test shows and no other.
3. IF the test shows no digest is compared THEN the hand-off SHALL carry the digest check to `05-across-the-gap` as a requirement of its brief.

### Requirement 10: `release.yml`'s waiting edits go in one diff

**User story:** As the owner, I want every edit waiting on `release.yml` shown to me once and rehearsed once, so that the file is reviewed as a whole and not three times. *(deploy; from open decision 8)*

1. THE diff shown to the owner SHALL hold three edits to `release.yml` and no other: Requirement 6's call of the shared script; the attesting of the four SBOMs and the attaching and attesting of the VEX document, as `signal-and-adoption`'s task R52.3 lists its behaviours; and the base image's name no longer passed at line 157. The `verify` job's own `pytest` line, its fallback when CI's verdict cannot be read, is not one of them and stays.
2. THE jobs SHALL be those `signal-and-adoption`'s task list records the owner decided on 2026-11-24, so that no job gains a grant: `stage` attests the four SBOMs it makes and `artifact` verifies them; `notes` writes the VEX document; `promote` attaches and attests the document, only when there is one. The change to `ci.yml` for Requirement 6 SHALL be shown to the owner with the `release.yml` diff.
3. WHEN line 157's argument is gone THE entry for it in `tests/test_no_moving_target.py` SHALL be gone too.
4. IF R52.3's edit needs a change to `.github/image-accepted.yaml` THEN THE change SHALL be written out for the owner to make, and no session SHALL edit that file.
5. WHEN the rehearsal of Requirement 6.5 has reached the brake and shows the four SBOMs' attestations verified THE task R52.3 in `signal-and-adoption` SHALL be marked done with the rehearsal's run named, and with a note that the document's attestation is proven at the next promotion.

### Requirement 11: The commit hook and the builder agree

**User story:** As a session closing a phase, I want the phase's commit to pass the hook and be found by the builder, so that neither is worked around. *(build; from open decision 1)*

1. WHEN a commit's subject is `<NN>: phase <n>: <title>`, with NN two digits, THE commit hook SHALL accept it.
2. WHEN a commit's subject has neither that form nor a Conventional Commits type THE commit hook SHALL refuse it, as it does today.

## Open decisions

1. **The builder's phase commit against the commit hook.** The builder's sync check looks for a commit whose subject is `04: phase <n>: <title>`; `.githooks/commit-msg` refuses any subject without a Conventional Commits type. Options: (a) the hook also accepts the builder's phase subject, held by a test; (b) the builder is changed to accept `chore(04): phase <n>: <title>`; (c) phases are not recorded with the builder, and its sync check is not used. Recommended: (a), because it is one line in this repository and leaves the owner's tool as it is; the phase's slices keep their Conventional Commits subjects. Held by Requirement 11. **Settled 2026-12-24 (owner):** (a), as recommended; the hook accepts `<NN>: phase <n>: <title>` beside the Conventional Commits types, a test holds both, and every slice inside a phase keeps its Conventional Commits subject.
2. **How a test file gets its suite (Requirement 5).** Options: (a) a table in `tests/` naming each file's suite, checked by the gate; (b) three folders, moving 351 files; (c) a rule that reads what the file imports and names. Recommended: (a), because (b) moves every test file and breaks each test that names another by path, and (c) cannot place a file that touches two things: of the 219 files that import `valvur`, 93 also name a workflow, a script, a document or the image's inputs. **Settled 2026-12-24 (owner):** (a), as recommended; one table in `tests/` names each file's suite, and no test file moves.
3. **Where the doctor shows every setting (Requirement 1.3).** Options: (a) always, in the report; (b) only with `valvur doctor --settings`; (c) only in `doctor --bundle`'s file. Recommended: (b), because 16 lines of defaults bury the report's failures, and the report without the flag is unchanged. *(The first review: the flag does add one entry to `valvur doctor --help`; Requirement 3.1 excepts it.)* **Settled 2026-12-24 (owner):** (b), as recommended; `valvur doctor --settings` shows all 16, and the report without the flag is what 1.7.0 prints.
4. **The record of a fetch (Requirement 2.5).** The malicious list's record has no `signature` field and OSV's is built apart. Options: (a) add the missing fields, removing none; (b) leave the records as they are and only share the code. Recommended: (a): additive, and 05's bundle manifest reads these records. **Settled 2026-12-24 (owner):** (a), as recommended; the malicious list's and OSV's records gain the fields the others have, and no field is removed or changes meaning (now Requirement 2.7). **Amended 2026-12-24 after the first review, and confirmed by the owner that day:** the decision's premise was wrong. Only the package-name index's record has `signature`; no record says how the data was checked. So every record gains one field, `checked` (Requirement 2.6), in place of two records gaining `signature`. It is still additive, and nothing is removed. **Amended again by decision 12.**
5. **The timing tests in the release.** `ci.yml` runs `-m "e2e or timing"`; `release.yml`'s artifact job runs `-m e2e`, so 16 timing tests do not run on the artifact. Options: (a) leave it, and say why in the script; (b) run them on the artifact too. Recommended: (a) unless the owner knows of no reason for the difference: timings on a shared runner fail for the runner's reasons, and a release should not. **Settled 2026-12-24 (owner):** (a), as recommended; the release's artifact job keeps `-m e2e`, and the shared script says why in a comment.
6. **👤 What a static mirror is checked against.** `docs/AIR-GAPPED.md:85` says "a static mirror is verified by the digests of what it serves". Read on 2026-12-24, a mirror named by `name_index_url` appears to be checked for a minimum count and for sort order, and no digest was found (`name_index/build.py:130`, `malicious.py:336`); this is to be confirmed by a test before anything is changed. If confirmed, options: (a) the sentence is corrected to what is checked; (b) a digest check is built, in 05, where the bundle's manifest carries digests. Recommended: (a) now and (b) in 05. **The owner's:** it is a sentence about trust. **Settled 2026-12-24 (owner):** correct now, build in 05; a test first confirms what a static mirror is checked against, then the sentence in `docs/AIR-GAPPED.md` says that and no more, and the digest check goes to `05-across-the-gap` with the bundle's manifest. This adds Requirement 9.
7. **👤 Where the lane commands and the landing script live (Requirement 7).** Some of this is the maintainer's private tooling, kept in other repositories. Options: (a) this spec changes that tooling, each change committed there and pushed by the owner; (b) the commands live in `scripts/` here and reach the remote machine; (c) Requirement 7 is left out. Recommended: (a) for the landing script and the remote machine's upkeep, (b) for the two lane commands, so a contributor has them. **The owner's:** it touches other projects. **Settled 2026-12-24 (owner):** split, as recommended; the landing script and the remote machine's upkeep are changed in the maintainer's private tooling and pushed by the owner, and the two lane commands live in `scripts/` here. **Amended 2026-12-24 by decision 10:** the private half is no longer specified in this repository.
8. **👤 `release.yml` (Requirement 6).** The change is shown first, as a diff. With it could go two edits already waiting for the owner: R52.3's attaching of the VEX and SBOMs, and `release.yml:157`'s second argument. Options: (a) all three in one diff and one rehearsal; (b) Requirement 6's alone. Recommended: (a). **The owner's:** the standing rule on that file. **Settled 2026-12-24 (owner):** one diff, one rehearsal; Requirement 6's change, R52.3's attaching of the VEX and SBOMs, and `release.yml:157`'s argument are shown to the owner together, approved together and rehearsed once. **Amended 2026-12-24 after the plan reviews:** that task's choice of signer needs no asking. Its task list records the owner's decision of 2026-11-24: `promote` attests the VEX document, so no job gains a grant, which is that task's option (b), where `stage` attests the four SBOMs (Requirement 10.2).
9. **👤 The tag, after a landing.** The first review's question: when the owner lands a release, should the tag follow by itself? Options: (a) a `tag` command of its own in the landing script, run by the owner after the landing, which refuses unless `main` is the landed commit and its checks have passed; (b) landing and tagging in one run; (c) no tag command, as today. Recommended: (a): the tag starts a release, so it gets its own keystroke, and the script answers "tag now or wait?" by checking. **The owner's:** the tag cannot be taken back once the release has run. **Settled 2026-12-24 (owner):** (a), as recommended; `tag` is its own command, run by the owner after the landing. By decision 10 it is built in the maintainer's private tooling, from the maintainer's own backlog.
10. **👤 Private tooling in this repository.** The plan review found the draft naming the maintainer's machine, its tooling and paths private to the maintainer, against the owner's rule of 2026-12-13. Options: (a) the rule stands: neutral wording, a remote runner named by a variable, and nothing private specified here; (b) naming them is now fine. Recommended: (a). **The owner's.** **Settled 2026-12-24 (owner):** (a); Requirement 7.4 holds it, the criteria on private tooling are withdrawn to the maintainer's own backlog, and the unpushed commits that named the tooling were remade before any push.
11. **👤 Where the builder's record lives.** `.builder/` holds the log, the findings and each review's full text. Options: (a) ignored by git here and backed up in the maintainer's private repository at each stage's end; (b) committed here; (c) ignored and not backed up. Recommended: (a). **The owner's.** **Settled 2026-12-24 (owner):** (a); `.gitignore` names `/.builder/`, and nothing of it is in this repository's history.
12. **👤 What `checked` records (Requirement 2.6).** The plan review found one fixed word per dataset untrue for a mirror. Options: (a) the checks actually made on the path the fetch took; (b) no new field in this spec. Recommended: (a). **The owner's:** it is a statement about trust. **Settled 2026-12-24 (owner):** (a); Requirements 2.6 and 2.9 hold it, and a test for each mirror case.
13. **👤 `valvur update` and a refused signature on the malicious list.** In 1.7.0 the refusal raises an error when that list alone is due. Options: (a) fix it and list it as a change; (b) keep it and record it in the backlog. Recommended: (a). **The owner's:** it changes behaviour in a spec that promises not to. **Settled 2026-12-24 (owner):** (a); Requirement 2.8, and the fourth entry of 8.6.
14. **👤 Where the builder's gate runs.** The builder runs the unit gate itself, on the machine the session is on, at the preflight and as each phase closes: nine runs. Options: (a) `./scripts/verify.sh` here at the preflight, then `scripts/lane.sh gate` from the close of phase 1, the same script run whole on the remote machine, with the changed command accepted by the owner once; (b) `./scripts/verify.sh` here throughout, each run waiting for the owner's word that the machine is free. Recommended: (a). **The owner's:** a changed gate command is the owner's to accept. **Settled 2026-12-24 (owner):** (a); D83q and task 1.4. The preflight's one run here waits for the owner's word that the machine is free, which was not given that day.
