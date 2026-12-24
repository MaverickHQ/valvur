# Hand-off: 04-simplify

- **Branch:** `build/04-simplify`, made 2026-12-24 on `build/after-1.7.0` (`893e7ed`), which is `main` at `986769f` (1.7.0) and one test fix.
- **The spec:** [`.kiro/specs/04-simplify/`](../../.kiro/specs/04-simplify/).
- **The gate:** `./scripts/verify.sh`, with the build's own tools and cache: `PATH="$HOME/.cache/valvur-build/bin:$PATH" VALVUR_CACHE="$HOME/.cache/valvur-build" VALVUR_IMAGE=valvur:dev PYTHONDONTWRITEBYTECODE=1`. From the close of phase 1 it is started by `scripts/lane.sh gate`.
- **The base's count:** 3,077 passed, 4 skipped, 140 deselected, on a remote Linux arm64 machine on 2026-12-24, for this branch's tree at `e3915e1` (documents and two test fixes over 1.7.0). Task 1.2 takes it again through the lane.
- **The workflow:** the builder (`tb`), from this spec on. The three specs before it (`valvur`, `self-healing-supply-chain`, `signal-and-adoption`) keep the format they were written in. The builder's own record (`.builder/`) is ignored by git and is in no history of this repository (open decision 11).
- **Numbering:** this spec's requirements start at 1, as each spec's do; its tasks are in the builder's form (`- [ ] 3. …`, `  - [ ] 3.2 …`), which `scripts/build_status.py` does not read, so the earlier specs' position is unchanged. Decisions carry on from D83 and ADRs from 0038. No earlier id is renumbered.
- **Nothing private is named here** (Requirement 7.4): no machine, account, private repository or path private to the maintainer, in a file or in a commit message. The search of D83p runs before every push.

Phase records are appended below as each phase closes.

## ADR notes, for the owner at the release gate

Written on the fast track in place of a grill; each is a choice that later specs build on.

- **ADR note:** a dataset's place is the cache's to name (`cache.PLACES`), and its default source is stated once, in the place the dataset table points at; `datasets` stays in `infra` and `cache` never imports it. No table of fetch functions is built: each dataset already has one function that a scan and `update` both reach, and a test now holds that. A uniform interface over the six is 05's to design, if its bundle needs one (D83c, D83d). (stage 2, reworked twice at stage 4)
- **ADR note:** `checked`, in a fetch's record, is the list of checks that fetch made on the path it took, from a fixed vocabulary; a signature is named only when this fetch verified one, so not from a static mirror, not without the verifying program, and not when the copy held was found current (D83e; open decision 12). (stage 4)
- **ADR note:** a command is one module under `valvur/commands/` with `register`, called once, and `run(args, runner=None)`, and `cli.COMMANDS` names them in the order `--help` prints; a command is not discovered by scanning the package, and never imports `cli` (D83g). (stage 2, reworked at stage 4)
- **ADR note:** the builder's gate is `./scripts/verify.sh` here at the preflight, and `scripts/lane.sh gate` from the close of phase 1, the same script run whole on a remote machine; the owner accepts the changed command once (D83q). (stage 4)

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
