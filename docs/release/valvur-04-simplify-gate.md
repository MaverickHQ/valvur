# Release gate: valvur 04-simplify

**Commit:** `b0d5f51130349c9ebd3b34835f885a5698da173c` · **Spec:** 04-simplify · **Date:** 2026-12-25

## Scans

| scan | command | result |
|---|---|---|
| the gate | `./scripts/verify.sh` | pass |
| the image lane, on Linux | `scripts/lane.sh image` | pass |
| the same as 1.7.0, on Linux | `scripts/lane.sh run 'export VALVUR_IMAGE=valvur:dev VALVUR_CACHE="$HOME/.cache/valvur-build"; uv sync -q --extra dev --locked && uv run -q python scripts/eval.py --jobs 4 --compare tests/eval/baseline.json --exact && uv run -q python scripts/same_output.py --released ghcr.io/maverickhq/valvur:1.7.0 --new valvur:dev && uv run -q python scripts/same_findings.py --released 1.7.0 --workspaces "$HOME/.cache/valvur-build/acceptance"'` | pass |

## Track

**Track:** fast · **Gates skipped by the track:** 1, 4, 6

**Settled by default:** none.

**ADR notes:** for the owner to promote to an ADR or drop
- a dataset's place is the cache's to name (`cache.PLACES`), and its default source is stated once, in the place the dataset table points at; `datasets` stays in `infra` and `cache` never imports it. No table of fetch functions is built: each dataset already has one function that a scan and `update` both reach, and a test now holds that. A uniform interface over the six is 05's to design, if its bundle needs one (D83c, D83d). (stage 2, reworked twice at stage 4)
- `checked`, in a fetch's record, is the list of checks that fetch made on the path it took, from a fixed vocabulary; a signature is named only when this fetch verified one, so not from a static mirror, not without the verifying program, and not when the copy held was found current (D83e; open decision 12). (stage 4)
- a command is one module under `valvur/commands/` with `register`, called once, and `run(args, runner=None)`, and `cli.COMMANDS` names them in the order `--help` prints; a command is not discovered by scanning the package, and never imports `cli` (D83g). (stage 2, reworked at stage 4)
- the builder's gate was to be `./scripts/verify.sh` at the preflight and `scripts/lane.sh gate` from the close of phase 1, the same script run whole on a remote machine (D83q). As built, every phase closed on `./scripts/verify.sh` on the developer's machine and the lane ran the Linux measurements; the owner carried the change of gate to 05 on 2026-12-25 (task 1.4). (stage 4, as built at stage 8)
- the build is one branch and one phase at a time, with the full gate at each phase's end and no scoped gate; one heavy run at a time on the remote machine. (stage 5)

## Accepted findings

None.

## Known limits

- **This approval publishes nothing.** No version, tag or image comes of it: it clears the branch for landing, and 04 rides with 05 in the next minor release.
- `promote`'s attestation of the VEX document, and its attachment to the release, are not rehearsed: a rehearsal is cancelled at the brake. Both are proven at the next promotion. The attestation is `promote`'s first step, after the owner's approval at the brake and before the re-tag, PyPI and the GitHub release, so if it fails the job stops with nothing published. The four SBOM attestations were made and verified in rehearsal 51760296341, on `aa4a35f`.
- Task 1.4 was not done here: the owner carried it to 05 on 2026-12-25. The builder's gate is still `./scripts/verify.sh` on the developer's machine, and every phase closed on it. `scripts/lane.sh gate` is built and tested, and becomes the gate at 05's preflight, when the owner accepts that command.
- zizmor at the auditor persona finds 12 on `release.yml` and `ci.yml`, on `main` and on this branch alike. This spec adds none and removes none.
- The Score and the two comparisons with 1.7.0 were measured on Linux arm64. On amd64 the branch has CI's end-to-end job and the rehearsal's `artifact` job, not those three measurements.
- CI and the rehearsal ran on `aa4a35f`. The commits after it change documents and one test file, `tests/test_lane.py`, and no CI has run on them yet: the required checks run on the head when it is pushed, before the landing.
- A static mirror's files are compared with no digest: the index by a count against a floor, the malicious list by its order. `docs/AIR-GAPPED.md` now says so, and 05 carries the fix as a requirement.
- `valvur update --clear` leaves `image-inputs` in the cache, a memo of the image's digest by image id. It is not a dataset, and 1.7.0 leaves it too.
- When Trivy's fetch of the database fails, the reason shown can be progress-bar text, with the cause cut off. Seen once, with the cache on a memory-backed folder.
- The help for `--clear` under the old name `cache` lists the database, the index and the KEV copy, and not OSV's databases, which it now removes. Requirement 3.1 holds every help text to 1.7.0's, byte for byte, so the sentence is left for a later spec.
- The first run of these scans failed at the gate on one test, which read the lane's runner from the shell that started it. `10cd978` fixed the test. The scans then passed at `b7f0edc`, and again at this record's commit after the release review's fixes.

## Open findings

- F66 (blocking): The record names `b7f0edc`, but the head is `2737e47`. That commit added the record and also changed `docs/README.md` (the index row for `docs/release/`), which the exit check does not count as a record file. **Why it blocks:** `release_scan` fails, so stage 8 cannot be approved. The cause is a documentation line, not code, but the check makes no such distinction. **Fix:** first commit every fix from this review that touches a file outside `docs/release/` and `docs/handoffs/` (`CHANGELOG.md`, `tasks.md`). Then run `tb release-scan --version 04-simplify` at that head, with the owner's yes for the run. Commit the record by itself. The index row is already in the tree, so the next record will not need it. Adding `docs/README.md` to `record_paths` in `release-gate.json` would avoid a rerun, but it changes the gate's own configuration, so it is the owner's choice.

<!-- scan_run: 105 -->
<!-- findings: 63bdc4a48fb452ecd34dff1682a3e65e80278436002cd901760191a4af47d103 -->
