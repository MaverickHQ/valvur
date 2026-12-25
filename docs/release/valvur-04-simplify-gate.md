# Release gate: valvur 04-simplify

**Commit:** `b7f0edc9df5ee935831467fa7d7992f64a2a99b3` · **Spec:** 04-simplify · **Date:** 2026-12-25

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
- the builder's gate is `./scripts/verify.sh` here at the preflight, and `scripts/lane.sh gate` from the close of phase 1, the same script run whole on a remote machine; the owner accepts the changed command once (D83q). (stage 4)
- the build is one branch and one phase at a time, with the full gate at each phase's end and no scoped gate; one heavy run at a time on the remote machine. (stage 5)

## Accepted findings

None.

## Known limits

- `promote`'s attestation of the VEX document, and its attachment to the release, are not rehearsed: a rehearsal is cancelled at the brake. Both are proven at the next promotion. The four SBOM attestations were made and verified in rehearsal 51760296341.
- Task 1.4 is open, and is the owner's: the builder's gate is still `./scripts/verify.sh` on the developer's machine. `scripts/lane.sh gate` is built and tested, and becomes the gate when the owner accepts that command.
- zizmor at the auditor persona finds 12 on `release.yml` and `ci.yml`, on `main` and on this branch alike. This spec adds none and removes none.
- The Score and the two comparisons with 1.7.0 were measured on Linux arm64. On amd64 the branch has CI's end-to-end job and the rehearsal's `artifact` job, not those three measurements.
- The first run of these scans failed at the gate on one test, which read the lane's runner from the shell that started it. `10cd978` fixed the test; this record is the second run.

## Open findings

None.

<!-- scan_run: 92 -->
<!-- findings: 807bbbdf40b12d34b44e1752235e42150989bf6cde81fb125dd084c521038b00 -->
