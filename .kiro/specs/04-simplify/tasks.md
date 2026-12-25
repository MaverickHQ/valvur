# Tasks: Phase 4, simplify

**Grilled 2026-12-24:** the owner settled the items in `requirements.md` §Open decisions that day. The owner confirmed `design.md` §Seams under test that day, and settled where the builder's gate runs (open decision 14). **Reviewed 2026-12-24** by fresh-eyes (agent), three times: the requirements (19 findings), the whole plan (NOT READY, 27 findings), and the reworked plan (NOT READY, 16 findings: the builder's gate and first commit, an import cycle, `checked` on the ordinary path, a decision misquoted, the search before a push). Each was folded in; the third review's fixes were checked against the code and not reviewed again.

**How to run:** in session, on `build/04-simplify`, which stands on `main` at `986769f` (1.7.0) and `893e7ed`. The gate is `./scripts/verify.sh` with the build's own tools and cache (`docs/handoffs/04-simplify.md`); from the close of group 1 the builder starts it as `scripts/lane.sh gate` (D83q).

It runs in three parts:
- **Part A, in the tree** (groups 0 to 5): the preflight, the hook and the lane, the tests, the settings, the datasets, the commands. One owner step: 1.4, the changed gate command.
- **Part B, with the owner** (group 6): starts after the owner's `[approval]` of the workflows' diff at 6.2.
- **Part C, the image lane and the guard** (groups 7 and 8): measured on Linux, and the release gate's evidence. Group 8 needs 1.7.0 published.

**Conventions:**
- **Group 0 is the builder's preflight:** each task is a fact with the command that re-checks it. Nothing is built and nothing is committed in it.
- **Slices:** each RED line is one red-to-green cycle at the seam it names (S1 to S16 in `design.md`), and one commit with a Conventional Commits subject. A line that begins *PIN* is a characterisation test: it is written first and passes on the unchanged code, and the change after it leaves it unchanged.
- **Phase commits:** groups 1 to 8 each close with `04: phase <n>: <title>`. The hook accepts that subject from 1.1, the first slice of the build.
- **Fakes** stand only at boundaries: the container runtime, the network (`tests/fake_registry.py`, a loopback server), the program that verifies signatures, `gh`, the remote runner.
- **Expected values** come from 1.7.0's output, recorded before the code moves, and from `requirements.md`'s numbers. Never from the code after the change.
- **Where heavy work runs:** the unit gate and every container run go through `scripts/lane.sh`. On the developer's machine they run only when the owner has said it is free; a session does not judge that for itself.

**Rules for this phase:**
- Nothing a scan reports changes. A slice that moves a Fingerprint, a tier, a Status or a byte of `--help` outside Requirement 8.6's list is wrong: stop and undo it.
- No workflow file is edited before the owner has approved the diff (6.2). `.github/image-accepted.yaml` is never edited by a session.
- Nothing in a file or a commit message names a machine, an account, a private repository or a path private to the maintainer (Requirement 7.4). D83p's search runs before every push, the first at 5.5.
- No push to `main`, no tag, no approval at the brake: those are the owner's.

- [x] 0. Preflight
  _Lane: foundation_
  _Held at the preflight, 2026-12-24: the builder's preflight record gives each of the seven commands as holding on that date, at `a01c38a`. They describe the tree before the build and are not expected to hold after it._
  - [x] 0.1 The branch stands on 1.7.0, and the product's code is 1.7.0's [auto]
    - Check: `git merge-base --is-ancestor v1.7.0 HEAD && git diff --quiet v1.7.0 -- src/valvur`
    - **Done when:** the command exits 0 at the preflight; its date is in the builder's preflight record.
    - _Requirements: R8.7_
  - [x] 0.2 There are 16 machine settings [auto]
    - Check: `test $(python3 -I -c "import ast,pathlib; t=ast.parse(pathlib.Path('src/valvur/settings.py').read_text()); print([len(n.value.keys) for n in ast.walk(t) if isinstance(n,(ast.Assign,ast.AnnAssign)) and isinstance(n.value,ast.Dict) and 'ENVIRONMENT' in ast.unparse(n).split('=')[0]][0])") = 16`
    - **Done when:** the command exits 0 at the preflight; its date is in the builder's preflight record.
    - _Requirements: R1.1_
  - [x] 0.3 Six datasets, and `Dataset` already has a `checked` of its own [auto]
    - Check: `grep -q "^ALL: tuple\[Dataset, ...\] = (DATABASE, NAME_INDEX, MALICIOUS, KEV, EPSS, OSV)$" src/valvur/datasets.py && grep -q "_kev_checked" src/valvur/datasets.py`
    - **Done when:** the command exits 0 at the preflight; its date is in the builder's preflight record.
    - _Requirements: R2.1_
  - [x] 0.4 A scan and `update` reach one function for each dataset, and `updating` does not import `fetching` [auto]
    - Check: `for f in "runner.update_db()" "name_index.build.refresh("; do grep -qF "$f" src/valvur/fetching.py && grep -qF "$f" src/valvur/updating.py || exit 1; done; for f in "updating.refresh_malicious(" "updating.refresh_kev(" "updating.refresh_epss(" "osv_offline.ensure("; do grep -qF "$f" src/valvur/fetching.py || exit 1; done; ! grep -q fetching src/valvur/updating.py`
    - **Done when:** the command exits 0 at the preflight; its date is in the builder's preflight record.
    - _Requirements: R2.2_
  - [x] 0.5 The cache's listing has `reuse`'s row; the five wrappers have no caller in the package [auto]
    - Check: `grep -q 'Entry("reuse"' src/valvur/cache.py && test $(grep -rhoE "_database_needs_refresh|_name_index_needs_refresh|_refresh_name_index|_ensure_image_for_update|_refresh_kev" src/valvur | wc -l) -eq 5`
    - **Done when:** the command exits 0 at the preflight; its date is in the builder's preflight record.
    - _Requirements: R2.4, R3.3_
  - [x] 0.6 The workflows spell the container suites' lines where the spec says [auto]
    - Check: `sed -n 194p .github/workflows/ci.yml | grep -qF 'pytest -q -m "e2e or timing" -rP' && sed -n 611,612p .github/workflows/release.yml | grep -cF -- '-m pytest -q -rP' | grep -qx 2 && sed -n 157p .github/workflows/release.yml | grep -qF check_image_licences.py`
    - **Done when:** the command exits 0 at the preflight; its date is in the builder's preflight record.
    - _Requirements: R6.1, R10.1_
  - [x] 0.7 351 test files, 12 golden help files, and the guide's two counts [auto]
    - Check: `test $(ls tests/test_*.py | wc -l) -eq 351 && test $(ls tests/fixtures/cli-help | wc -l) -eq 12 && grep -q "Nine commands" docs/CLI.md && grep -q "eight commands" docs/CLI.md`
    - **Done when:** the command exits 0 at the preflight; its date is in the builder's preflight record.
    - _Requirements: R5.1, R3.4_

- [x] 1. The commit hook, and the gate's lane
  _Lane: foundation · Depends: 0_
  - [x] 1.1 The hook accepts a phase subject and still refuses a bare one [auto]
    - RED `test_a_phase_subject_passes_the_hook` (S12): `04: phase 1: the hook` exits 0.
    - RED `test_a_subject_with_no_type_is_still_refused` (S12): `update things` and `4: phase 1: x` exit 1; `feat(r1.1): x` exits 0.
    - **Done when:** both pass.
    - _Requirements: R11.1, R11.2_
  - [x] 1.2 `scripts/lane.sh gate` and `run` [auto]
    - RED `test_with_no_runner_set_the_lane_runs_here_and_says_so` (S14).
    - RED `test_gate_sends_the_base_commit_and_one_patch_and_pushes_nothing` (S14): with a recording runner, an unpushed head, an uncommitted change and an untracked file all travel; an ignored file does not; no `git push` is made.
    - RED `test_the_patch_is_applied_to_the_index_in_a_fresh_folder` (S14): the remote script checks the base out into a temporary folder, runs `git apply --index`, and removes the folder at the end.
    - RED `test_a_large_patch_travels_in_pieces_and_is_joined` (S14).
    - RED `test_gate_runs_verify_sh_itself` (S14): the remote command names `scripts/verify.sh` and no list of its steps.
    - RED `test_the_script_names_no_machine_account_or_private_path` (S14).
    - **Done when:** `scripts/lane.sh gate` prints the gate's own last line for this branch from a remote machine, with nothing pushed, and that passing count is in the hand-off as the base's, beside the 3,077 measured on 2026-12-24.
    - _Requirements: R7.1, R7.3, R7.4_
  - [x] 1.3 1.7.0's help for `init` joins the golden files [auto]
    - RED `test_init_help_is_what_1_7_0_printed` (S6): `tests/fixtures/cli-help/init.txt`, captured from the tree while 0.1 still holds, and `init` added to the golden test's `COMMANDS`.
    - **Done when:** the golden test holds 13 files and passes.
    - _Requirements: R3.1_
  - [x] 1.4 ~~The owner accepts the gate's new command~~ [approval]
    - **Carried to 05, the owner 2026-12-25.** Not done here. Every phase of this spec closed on `./scripts/verify.sh` on the developer's machine, and the lane ran the Linux measurements. The owner accepts `scripts/lane.sh gate` as the builder's gate at 05's preflight, and 05's first phase commit passes the gate through the lane. The "Done when" below is as approved and can no longer be met as written: group 1's phase commit (`9ca32c3`) closed on `./scripts/verify.sh`.
    - The builder's gate becomes `scripts/lane.sh gate`: the same `verify.sh`, whole, on the remote machine. The builder refuses a changed gate command until the owner accepts that exact command.
    - **Done when:** the owner has typed the builder's approval of the gate, and this group's phase commit has passed the gate through the lane. Checks R7.1.
    - _Requirements: R7.1_

- [x] 2. A test depends only on what it makes, and says what it exercises
  _Lane: tests · Depends: 1_
  - [x] 2.1 Tracer: one file in one suite, checked [auto]
    - RED `test_a_file_in_no_suite_fails_and_is_named` (S7): on a temporary `tests/` with one unlisted `test_x.py`, `check_tests.py` exits 1 and prints its name.
    - RED `test_a_file_in_two_suites_fails_and_is_named` (S7).
    - RED `test_asking_for_one_suite_runs_only_its_files` (S7): a collection run with `-m pipeline` on the temporary tree holds that suite's tests and no other.
    - **Done when:** `tests/suites.toml` exists with the three lists, `conftest.py` marks from it, and `pyproject.toml` declares the three markers.
    - _Requirements: R5.1, R5.2, R5.4_
  - [x] 2.2 Every test file is given its suite [auto]
    - Assign each of the 351 files: `product` when its failure means valvur's code is wrong; `pipeline` for workflows, repository scripts and the image's inputs; `documents` for the README, the guides, the specs and the changelog.
    - RED `test_every_test_file_here_is_in_exactly_one_suite` (S7), on the real tree.
    - RED `test_the_gate_runs_the_test_check` (S7): `verify.sh` names the step.
    - **Done when:** `check_tests.py` exits 0 on the tree, `verify.sh` runs all three suites, and the passing count is no lower than 1.2's.
    - _Requirements: R5.1, R5.3_
  - [x] 2.3 Untracked files change no result [auto]
    - RED `test_the_unit_suite_ignores_untracked_files` (S8): with an untracked folder under each of `docs/`, `tests/` and `.github/`, the tests that read those folders give the result they give without them. `test_documents.py`, `test_image_gate.py:132` and `test_no_moving_target.py:50` read git's list. An untracked `tests/test_*.py` is the stated exception.
    - **Done when:** the test passes, and a folder under `docs/` that git ignores no longer has to ignore itself for the suite to pass.
    - _Requirements: R4.1_
  - [x] 2.4 Git is given a clean configuration [auto]
    - RED `test_a_hostile_git_configuration_changes_no_result` (S8): under a global configuration that signs commits, names the default branch `trunk` and sets `core.hooksPath`, a sample of the 22 files that run `git` passes as before.
    - **Done when:** the autouse fixture is in `conftest.py`, and the unit gate passes with `GIT_CONFIG_GLOBAL` pointed at that file from outside.
    - _Requirements: R4.2_
  - [x] 2.5 The program beside the interpreter, and containers by name [auto]
    - RED `test_the_helper_gives_the_valvur_beside_the_interpreter` (S8); the tests that start `valvur` as a program use it.
    - RED `test_the_container_tests_count_only_what_they_made` (S9): `test_constraints_interruption.py:141` and `test_two_scan_containers.py:28` filter by the name of the container the test started; `test_snapshot.py:133` filters the volume by that container's own name, since the volume carries no label.
    - **Done when:** the container suites pass on Linux, through `scripts/lane.sh run`, while a second scan of another Workspace runs there.
    - _Requirements: R4.3, R4.4_
  - [x] 2.6 The four calls a test may not make [auto]
    - RED `test_reading_the_whole_temporary_folder_is_refused` (S7).
    - RED `test_listing_every_container_or_volume_is_refused` (S7): an argument list for `ps` or `volume ls` with no `--filter`, or with a filter whose value is a string literal (`name=valvur-`, `name=-snapshot`): the value must hold a name the test made.
    - RED `test_walking_a_folder_of_the_repository_is_refused` (S7): `iterdir`, `glob`, `rglob` on a path built from the repository's root.
    - RED `test_starting_a_bare_valvur_is_refused` (S7).
    - RED `test_an_exception_needs_its_reason` (S7): an `[[allowed]]` entry with no `reason` fails.
    - **Done when:** the check runs on the tree and passes; each use that stays is in `[[allowed]]` with its reason, and none of the uses 2.3 to 2.5 fixed is.
    - _Requirements: R4.5_

- [x] 3. Every machine setting is described once
  _Lane: host · Depends: 2_
  - [x] 3.1 Tracer: 1.7.0's defaults, pinned [auto]
    - PIN `test_each_setting_falls_back_to_what_1_7_0_used` (S1): for each of the 16, with nothing set, the value the code uses, written out in the test from 1.7.0's call sites.
    - PIN `test_a_retired_variable_still_works_and_warns_once` (S1).
    - **Done when:** both pass on the unchanged code.
    - _Requirements: R1.2, R1.5_
  - [x] 3.2 The table holds the default and the meaning [auto]
    - RED `test_every_setting_has_a_default_or_says_how_it_is_found` (S1).
    - RED `test_every_setting_says_what_it_does_in_one_line` (S1).
    - RED `test_no_module_states_a_default_of_its_own` (S1): each call site asks `settings.default`; a second literal of a default in `src/valvur` fails.
    - **Done when:** 3.1's tests pass unchanged.
    - _Requirements: R1.1, R1.2_
  - [x] 3.3 `valvur doctor --settings` [auto]
    - RED `test_doctor_settings_lists_all_sixteen_with_value_and_source` (S3): one from a variable, one from the file, the rest `default`.
    - RED `test_doctor_without_the_flag_prints_what_it_printed` (S3).
    - Re-record `tests/fixtures/cli-help/doctor.txt` once; the difference is the flag in the usage line and its one entry, and nothing else.
    - **Done when:** the golden test passes with that one file changed.
    - _Requirements: R1.3, R3.1_
  - [x] 3.4 The guides' tables are generated [auto]
    - RED `test_the_cli_guide_lists_all_sixteen_settings` (S2).
    - RED `test_the_air_gapped_table_names_what_it_named_with_its_own_text` (S2): the same 11 rows, the guide's longer text kept beside the table's line.
    - **Done when:** `scripts/generate_docs.py --check` passes.
    - _Requirements: R1.4_

- [x] 4. Each dataset is described once
  _Lane: host · Depends: 3_
  - [x] 4.1 Tracer: one function each, today's differences and today's records, pinned [auto]
    - PIN `test_a_scan_and_an_update_reach_the_same_function_for_each_dataset` (S4): each of the six replaced by a recorder, both callers run, each recorder called by both. If one dataset has two functions, a slice here makes them one, in the module the first lives in, before 4.2.
    - PIN `test_a_scan_and_an_update_ask_the_same_source_the_same_thing` (S4): the requests each makes of the fake registry and the loopback server.
    - PIN, one test for each difference D83d lists (S4): `update` builds with `--build-index`, and when the published copy cannot be reached, and a scan never does; a refused signature stops a scan and is reported by `update`; a scan asks for sizes first; the two orders; `update`'s early return when the database fails; `update`'s one lock for the index and the malicious list; what each fetches when absent, stale, and with `fetch = never` or `--if-stale`.
    - PIN `test_each_fetch_record_has_the_fields_1_7_0_writes` (S4): `what`, `source`, `size_mb` (null for KEV and the malicious list), `seconds`; `signature` on the index's; OSV's, one per ecosystem.
    - PIN `test_whatever_reads_run_json_passes_over_a_field_it_does_not_know` (S4).
    - **Done when:** all pass on the unchanged code.
    - _Requirements: R2.2, R2.3, R2.7_
  - [x] 4.2 The cache names each place; the table says where each source is stated [auto]
    - RED `test_places_and_datasets_have_the_same_six_keys` (S15).
    - RED `test_every_dataset_names_its_place_and_its_source` (S15).
    - RED `test_no_default_source_is_written_twice` (S15): for the index and the malicious list the source is the index repository's setting, not the mirror's.
    - **Done when:** `cache`'s own functions read `PLACES`, the layers check passes, and 4.1's tests pass unchanged.
    - _Requirements: R2.1_
  - [x] 4.3 `update` reports a refused signature on the malicious list [auto]
    - RED `test_update_reports_a_refused_malicious_signature_and_ends_not_ok` (S4): with that list alone due.
    - **Done when:** it passes, and the PIN for the index's refusal is unchanged.
    - _Requirements: R2.8_
  - [x] 4.4 Every record says which checks its fetch made [auto]
    - PIN, one test per dataset and source (S4, S13): what the code checks today on each path (the published source, a registry mirror, a static mirror, a mirror over `http://`), and on the two conditions (the verifying program absent; the copy held found current), recorded as words from `datasets.CHECKS`.
    - RED `test_every_fetch_record_carries_the_checks_its_fetch_made` (S4): all six, and the image's (`runtime`).
    - RED `test_a_static_mirror_of_the_index_does_not_say_signature` (S13).
    - RED `test_a_mirror_over_plain_http_does_not_say_tls` (S13).
    - RED `test_without_the_verifying_program_no_record_says_signature` (S4): the program faked absent, and present, on one machine.
    - RED `test_a_copy_found_current_says_only_what_was_compared` (S4).
    - RED `test_osvs_records_gain_the_field_where_they_are_made` (S4): no `infra` module imports `app`.
    - **Done when:** 4.1's record test passes unchanged, the layers check passes, every test that patches `updating.refresh_*` passes untouched or is named in the hand-off with what changed, and the table of dataset by source and condition is in the hand-off.
    - _Requirements: R2.6, R2.7, R2.9_
  - [x] 4.5 The cache lists and clears every dataset [auto]
    - RED `test_the_listing_has_a_row_for_osvs_databases_and_keeps_reuses` (S5): `tests/test_gate_cache.py`'s list gains `osv` and loses none.
    - RED `test_an_absent_osv_row_says_when_it_is_fetched` (S5): no `KeyError` from `fetch_note`.
    - RED `test_osvs_row_gives_the_oldest_ecosystems_age_and_how_many_are_held` (S5).
    - RED `test_the_total_counts_the_malicious_list_once` (S5).
    - RED `test_clearing_leaves_no_dataset_behind_and_still_clears_reuse` (S5).
    - **Done when:** the five pass through `cli.main`, and `doctor`'s cache line shows the new total.
    - _Requirements: R2.4, R2.5_
  - [x] 4.6 What a static mirror is checked against, recorded, then said [auto]
    - PIN `test_what_a_static_mirror_of_the_index_is_checked_for` (S13): altered at the same length, cut to just under the minimum count, cut but still over it, out of order: each accepted or refused, with the reason.
    - PIN `test_what_a_static_mirror_of_the_malicious_list_is_checked_for` (S13): the same four.
    - RED `test_the_guide_names_those_checks_and_no_other` (S2): the sentence at `docs/AIR-GAPPED.md:85`, and 4.4's table beside it.
    - **Done when:** the sentence matches the eight results; if no digest is compared, the hand-off's *For 05* section carries the digest check as a requirement of 05's brief.
    - _Requirements: R9.1, R9.2, R9.3_

- [x] 5. A command is one module
  _Lane: host · Depends: 4_
  - [x] 5.1 Tracer: one command moved, help unchanged [auto]
    - Restate `tests/test_cli_commands.py`'s check on handlers' names: every printed name in `COMMANDS` maps to a module with `register` and `run(args, runner=None)`, and each module is registered once.
    - RED `test_every_command_is_registered_from_its_own_module` (S6): fails for all but the one moved (`check`, the smallest).
    - RED `test_no_command_imports_the_entry_module` (S6).
    - **Done when:** `check` is `commands/check.py`, a test that injects a runner through `cli.main` still passes, the layers' file lists the new modules, `tests/fixtures/deferred-imports.txt` holds the new deferred import with its reason, and the golden test passes untouched.
    - _Requirements: R3.1, R3.2_
  - [x] 5.2 The other nine [auto]
    - One slice per module, in `--help`'s order: `scan`, `update`, `read` (which registers `findings`, `explain` and `status` in its one call), `doctor`, `gate`, `suppress`, `init`, `cache`, `mcp`; what two of them share goes to `commands/_shared.py`. After each: the golden test, `test_cli_commands.py`, and the deferred imports' file.
    - RED `test_the_entry_module_holds_the_table_and_no_commands_logic` (S6): `cli.py` defines no `_cmd_*`, and builds one parser, once.
    - **Done when:** 5.1's tests pass for all ten, and the layers check passes.
    - _Requirements: R3.1, R3.2_
  - [x] 5.3 The five wrappers go [auto]
    - RED `test_cli_holds_no_function_that_nothing_in_the_package_calls` (S6).
    - Move each test that called one to the function it wrapped; name in the hand-off any test whose only subject was the wrapper.
    - **Done when:** the five names appear nowhere in `src/` or `tests/`, and the passing count is recorded against 1.2's with each deleted test named.
    - _Requirements: R3.3, R5.3_
  - [x] 5.4 The guide states one number of commands [auto]
    - RED `test_the_cli_guide_counts_the_commands_once_from_the_table` (S2).
    - **Done when:** `docs/CLI.md` has no hand-written count, and `generate_docs.py --check` passes.
    - _Requirements: R3.4_
  - [x] 5.5 Search, then push the branch and open the pull request [auto]
    - Search the lines the push would add (`git diff origin/main...HEAD`, added lines only) and every commit message on the branch for each term in `.builder/project/private-terms.txt`. Not hits: `~/.config/valvur`, `~/.cache/valvur`, and the build's scratch cache as `CLAUDE.md` names it. A hit stops the push until the text is changed and, for a commit message, the commit remade. If the terms' file is absent, stop.
    - Push `build/04-simplify`; open the pull request against `main`; wait for the required checks. The same search runs before every later push of this branch.
    - **Done when:** the search's empty result and the number of terms searched are in the hand-off, and every required check has passed on the branch's head.
    - _Requirements: R7.4_

- [x] 6. CI and the release run the container suites one way
  _Lane: pipeline · Depends: 5_
  - [x] 6.1 The script [auto]
    - RED `test_the_script_runs_the_constraints_then_the_rest_once_each` (S10): with a recording interpreter, three runs at most, and no constraint file named in the second.
    - RED `test_every_run_keeps_the_report_of_passed_output` (S10): each is `-m pytest -q -rP`.
    - RED `test_timing_runs_only_when_asked` (S10).
    - RED `test_the_interpreters_folder_is_never_put_on_the_path` (S10).
    - **Done when:** `scripts/container_suites.sh` passes the four, and says in a comment why the release does not run the timing tests.
    - _Requirements: R6.1, R6.2, R6.3_
  - [x] 6.2 The owner reads the workflows' diff [approval]
    - Prepare, uncommitted, one diff. In `ci.yml`: the end-to-end job calls the script with `--timing`. In `release.yml`, three edits and no other: the artifact job calls the script; `stage` attests the four SBOMs it makes, `artifact` verifies them, `notes` writes the VEX document, and `promote` attaches and attests the document when there is one, as phase 52's R52.3 in `signal-and-adoption` lists its behaviours and records the decision of 2026-11-24; line 157 without the base image's name. The `verify` job's own `pytest` line stays. Show the diff. If that task needs `.github/image-accepted.yaml` changed, write the change out for the owner to make.
    - **Done when:** the owner has approved the diff in words. Checks R6.4, R10.1, R10.2, R10.4.
    - **Approved, 2026-12-25:** the owner read the diff (132 lines added, 10 removed, over the two workflows) and answered "approved". `.github/image-accepted.yaml` needed no change.
    - _Requirements: R6.4, R10.1, R10.2, R10.4_
  - [x] 6.3 The approved diff, committed with its tests [auto]
    - RED `test_ci_starts_the_container_suites_through_the_script` (S11): no `pytest` line of its own for those suites; the test that pins the old line (`test_timing_marked.py:77`) moves with it. `test_ci_verdict.py`'s pin of the `verify` job's fallback is not touched.
    - RED `test_the_release_starts_the_container_suites_through_the_script` (S11): no `--timing`; nothing but the interpreter and the image differs from CI's call.
    - RED `test_line_157s_entry_is_gone_from_the_moving_target_list` (S11).
    - The tests of phase 52's R52.3, as `signal-and-adoption/tasks.md` names them: the constraint tests restated for the new steps and their grants, and no job gaining a grant.
    - **Done when:** the unit gate passes, the committed diff is byte for byte the one approved, the search of 5.5 has run, and the pull request's end-to-end jobs pass on both architectures.
    - _Requirements: R6.1, R6.2, R6.3, R10.1, R10.3_
  - [x] 6.4 The rehearsal [auto]
    - `gh workflow run release.yml --ref build/04-simplify`; watch it to the brake; cancel it there.
    - **Done when:** every job before `promote` has passed on both architectures; the four SBOMs' attestations were made by `stage` and verified by `artifact`; the document was written and validated; phase 52's R52.3 is marked done in `signal-and-adoption/tasks.md` with the run named, and with the note that the document's own attestation is proven at the next promotion.
    - **As run, 2026-12-25:** run 51747359478 on `c2d4434` failed in `artifact` at the self-scan gate, since the SBOMs were downloaded into the tree that gate scans. The owner approved a two-line fix (`aa4a35f`). Run 51760296341 on `aa4a35f` passed every job before `promote` on both architectures and was cancelled at the brake: four attestations made and verified, and the document written with 6 statements. Phase 52's R52.3 in `signal-and-adoption` is marked done with the run named.
    - _Requirements: R6.5, R10.5_

- [x] 7. The image lane
  _Lane: pipeline · Depends: 6_
  - [x] 7.1 `scripts/lane.sh image` [auto]
    - RED `test_image_runs_its_five_steps_in_order_and_prints_a_line_for_each` (S14): refresh the data, build, the image gate, the scan of valvur by itself, the container suites through 6.1's script.
    - **As built, 2026-12-25:** the build runs first and the data second. `valvur update` needs an image to fetch the database with, and a machine that has never built one has none. The data still comes before the image gate.
    - RED `test_a_failed_step_is_named_and_the_later_ones_still_report` (S14).
    - **Done when:** it has run once on Linux for this branch, and the five lines are in the hand-off.
    - _Requirements: R7.2, R7.3_

- [x] 8. Nothing a scan reports has changed
  _Lane: pipeline · Depends: 7_
  - [x] 8.1 The comparison script [auto]
    - RED `test_a_fingerprint_missing_from_one_side_is_reported` (S16).
    - RED `test_a_tier_that_differs_is_reported` (S16).
    - RED `test_a_status_that_differs_is_reported` (S16).
    - RED `test_two_identical_results_pass_with_a_line_for_each_workspace` (S16).
    - RED `test_an_unpublished_release_ends_with_what_it_waits_for` (S16).
    - **Done when:** `scripts/same_findings.py` passes the five.
    - _Requirements: R8.3, R8.7_
  - [x] 8.2 The measurements, on Linux [wait]
    - Waits for: 1.7.0 published, the wheel on PyPI and the image in the registry. Then, through `scripts/lane.sh run`: `scripts/eval.py --compare tests/eval/baseline.json --exact`; `scripts/same_output.py` between the published 1.7.0 image and the head's; `scripts/same_findings.py --released 1.7.0` over the acceptance set's Workspaces.
    - **Done when:** all three end 0, and each one's last line is in the hand-off with the date and the commit.
    - _Requirements: R8.1, R8.2, R8.3, R8.7_
  - [x] 8.3 The acceptance set, the contracts and the list of changes [auto]
    - `gh workflow run acceptance.yml --ref build/04-simplify`, and its result.
    - `git diff 986769f -- tests/eval/baseline.json docs/PROTOCOL.md tests/test_contract.py tests/test_reply_schema.py`: empty, and its output in the hand-off.
    - Write Requirement 8.6's six changes into the hand-off, each with the test that holds it, and into `CHANGELOG.md`'s *Unreleased*.
    - **Done when:** the acceptance run has passed; the diff is empty; a reader of the hand-off can find each of the six.
    - _Requirements: R8.4, R8.5, R8.6_
