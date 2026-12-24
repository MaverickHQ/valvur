# The self-healing supply chain: tasks

**Written 2026-10-21, after the nightly `acceptance` run failed on 2026-10-20 and
2026-10-21 (#234).** The owner asked how the build could check and update itself when this
happens, without them in the loop and without another incident like it. This spec is the
answer: [requirements.md](requirements.md) says what, and [design.md](design.md) says how,
including the decisions D81a to D81ac with their fallbacks.

**Amended 2026-10-24,** while 1.5.4 was prepared. The owner's goal is updates that are "fully
automated and headless", without babysitting. Four things found that day would still need
the owner, or fail in silence. Each is a requirement, a D81 row and its tasks:
- a watchdog over the scheduled workflows (Requirement 15, D81s, R42.5);
- a gate on the image that ships, not only the tree (Requirement 16, D81t, R43.4);
- a heal for a base image whose tag has stopped moving (Requirement 17, D81u, R44.9);
- Scanner upgrades that prepare themselves (Requirement 18, D81v, Phase R47).

**Approved in halves** (the owner, 2026-10-24): R42 and R43 now, R44 onward after a decision
of the owner's, as §0's item 7 says. R42.1 records the date and the half.

**Amended 2026-11-21 (amendment 5),** after 1.6.2. The nightly's scan of the published 1.6.1
image blocked on 51 vulnerabilities, 47 of them in what the heal as specced never touches,
and clearing them by hand took the owner three sittings. The owner approved Requirements 19
to 24 that day and gave a standing authorisation for security-only releases. Each is a D81
row and its tasks. The owner accepted D81x to D81ac on 2026-11-22 (checkpoint B):
- the image built from pinned packages alone, and holding only what valvur loads
  (Requirements 22 and 23, D81ab and D81ac, R44.10 and R44.11);
- a heal for the Dockerfile's raises, its Go pin and its base digest (Requirement 19, D81x,
  R44.12 to R44.14);
- an image patch that releases itself when nothing a scan depends on has moved
  (Requirement 21, D81aa, R45.6 and R45.7);
- the weekly session on the escalations, and watched (Requirements 20 and 24, D81y and D81z,
  R46.3).

**The test-driven pass over amendment 5's eight tasks** was made on 2026-11-22, for
checkpoint C, which the owner approved that day. Each names its **Seam** and marks a **Guard**, a **Record** or a **Proof** as
[the signal-and-adoption list's §2](../signal-and-adoption/tasks.md) defines them, and says
what the pass added or changed. The tasks approved before amendment 5 are as they were.

**IDs.** Phases R42 to R47 continue [the main list](../valvur/tasks.md). Tasks are
`R<phase>.<n>`, in the main list's format, so `scripts/build_status.py` can read them once
R42.1 has taught it to. Each task names the criteria it builds, as `_Requirements:_`.

**Contents:** 0 starting the build · 1 order · 2 the phases · 3 the owner queue · 4 what this
does not change

---

## 0. Starting the build

**The start prompt, verbatim:**

> Build the spec in .kiro/specs/self-healing-supply-chain/ in /Users/maverick/security-scanner.
> Read CLAUDE.md, then that spec's tasks.md §0, and work unattended as
> .kiro/specs/valvur/tasks.md §1 to §4 say, starting at R42.1 on a branch cut from
> origin/spec/self-healing-supply-chain.

**The main list's §1 to §4 apply unchanged:** one executor, test-driven slices, phase commits,
phases stacked, never a push to `main` or of a tag, the stop conditions, and the build caches.
Eight things differ:

1. **Until R42.1 is ticked,** `build_status.py` reads only the main list and would report the
   build finished. Resume with the start prompt above. After R42.1, the main list's resume
   prompt finds this spec by itself.
2. **Branches.** `origin/spec/self-healing-supply-chain` holds this spec. It sits on
   `2d000ce`, the first commit of `chore/before-1.5.4`: #227's commit, carried by cherry-pick,
   because #227 no longer fast-forwarded and auto mode refuses a force-push.
   `release/1.5.4` carries that commit to `main`, so once 1.5.4 lands, the spec's base is in
   `main` and R42's pull request fast-forwards. Cut R42's branch,
   `build/r42-the-incident-closed`, from `origin/spec/self-healing-supply-chain`, so the spec
   lands with R42's pull request. Later phases stack as the main list's §4 says. The local
   branch of that name on `3d502c4` on the owner's Mac is the first draft; it was never
   pushed.
3. **R42.2 did not stack.** The lock fix closed a live incident, so it was a pull request of
   its own: #235, from `fix/checkov-lock-aiohttp-certifi-signed`, landed on `main` as
   `1cc920a` and `af7f82c` on 2026-10-24.
4. **Tasks marked 👤 run in the owner's session.** In R28.2 the executor's auto mode refused to
   write an auto-merge workflow, as a merge without review, and the owner built it. The 👤
   tasks write workflows that grant merge, tag or promote power. For each one, the executor:
   1. writes and tests every script the workflow calls;
   2. attempts the workflow itself;
   3. if auto mode refuses, never routes around it. It writes the workflow's design into the
      task's STATUS, adds a §3 row, and goes on with the next task that does not depend on
      it.
5. **Owner settings gate the live steps, never the tests.** The App, the environments and the
   tag key are §3's. Every test fakes the network, so nothing waits for them except the live
   proofs (R44.8, R45.5).
6. **No agent runs.** No `claude -p` here, so there is no cost cap to keep.
7. **Approved in halves** (the owner, 2026-10-24).
   - **Now:** R42 and R43, with the watchdog (R42.5) and the image gate (R43.4). Neither
     grants any power to merge, tag or release.
   - **Later:** R44 onward, with the base-image heal (R44.9) and Phase R47. R44 and R45 give
     an App standing power to merge, tag and release on a security tool's repository. Every
     security re-lock of October 2026 (10-02, 10-08, 10-21, 10-23) came from Checkov's tree
     of 97 packages, and valvur itself has no runtime dependency. So the owner first weighs
     R44 and R45 against fewer packages: Checkov's tree shrunk, or Checkov replaced, which
     ADR-0019's reopening would decide. Any D81 row that changes is changed before R44
     starts.
   - **The executor stops after R43's phase commit,** as the main list's §1 stops after R39.
     It says in §3's decision row that the row is ready. The second half starts with the
     prompt above once the owner has decided.

8. **Where each step runs,** from R44 on: the signal-and-adoption design's *How the build
   runs* (D82t). The executor is on the owner's Mac. The image, `-m e2e`, the acceptance set
   and the Score are on the dev machine, which holds no token and no key. Each phase has a
   budget in hours there, and stops when it passes it.

**Signed commits.** The executor signs its commits with the owner's SSH key on this Mac
(`commit.gpgsign`), or in a cloud session as D61 (g) says. `698b21e` was made unsigned in a
scratch clone; R42.2 carried it as a signed cherry-pick.

---

## 1. Order

```
R42 the incident closed, one writer for the lock ─► R43 the nightly judges valvur
                                                          │
R46 time to heal, the documents ◄── R45 security patches release ◄── R44 the lock heals itself
   │
   └─► R47 Scanner upgrades prepare themselves
```

- **R42 first:** it closes #234's cause and stops the two Dependabot updaters writing a lock
  that the heal will own.
- **R43 before R44:** the heal plans from `advisory_published` (R43.1), and the healing window
  (R43.3) is what makes a heal in progress green rather than an incident.
- **R44 before R45:** a release needs a healed `main`.
- **R45 needs three owner settings** (§3), so the work that needs none comes first.
- **R46 after R45:** it measures and documents what exists.
- **Amendment 5's tasks sit in the phases they extend.** R44.10 and R44.11 need no owner
  setting and no App, so they may be built first, beside R44.1. R44.12 to R44.14 follow
  R44.6, whose workflow they extend; R45.6 and R45.7 follow R45.4; R46.3 follows R46.2.
- **R47 last:** a Scanner upgrade lands as the App, under R44's policy, so it needs R44 and
  R45 built. The watchdog (R42.5) and the image check (R43.4) grant no power to merge, tag or
  release, so they sit in the first two phases.

---

## 2. The phases

### Phase R42: the incident closed, and one writer for the Checkov lock

- [x] **R42.1** **This spec on the build's rails** (D81). Behaviours:
  1. `build_status.position` reads the main list, then each other `.kiro/specs/*/tasks.md` in
     name order, and returns this spec's first unchecked task when the main list has none.
     A spec missing on a ref reads as an empty list, not an error.
  2. `shape_errors` checks each list.
  3. `acceptance.ticked` reads every spec's list, so an `until` naming a task here resolves.
  4. The main `tasks.md` gains:
     - an amendment paragraph in its header: approved in halves on 2026-10-24, at the owner's
       word, R42 and R43 first (§0, item 7), with Phases R42 to R47 here;
     - D81's row in §5, pointing to design.md;
     - R42 to R47 in §6;
     - a §8 row pointing to §3 here.

     `CLAUDE.md` §9's *Spec-driven* line names `.kiro/specs/*/`.

  _Requirements: 14.1, 14.2, 14.3_

  **STATUS 2026-10-24:** ✅ 1 to 4, in a cloud session (D61).
  - `build_status.position` takes the lists in order, and `task_lists(repo, ref)` reads the main
    list, then every other `.kiro/specs/*/tasks.md` on the ref by name; a spec the ref does not
    hold is not read, so `origin/main` reads as today until R42 lands.
  - The live lists both pass `shape_errors`; `acceptance.task_list` reads every spec's list
    before the archives, so `ticked` resolves an `until` naming R42 to R47.
  - The main list gained the amendment paragraph (approved in halves on 2026-10-24, R42 and R43
    first), D81's row, R42 to R47 in §6 and §8's row pointing to §3 here. `CLAUDE.md` §9 names
    `.kiro/specs/*/`, at 199 lines. Requirement 14 is defined as N3.6.

- [x] **R42.2** **The lock fix lands** (#234). Behaviours:
  1. `fix/checkov-lock-aiohttp-certifi` (`698b21e`) is signed again on `origin/main`, by a
     cherry-pick onto a new branch (auto mode refuses `git commit --amend`), pushed, and
     opened as its own pull request. The body has these sections:
     - the advisory table in requirements.md;
     - the change;
     - why Dependabot did not fix it;
     - the verification below;
     - the follow-up (behaviour 3);
     - `Refs #234`.
  2. Its required checks pass.
  3. §3: the owner lands it and releases 1.5.4. If 1.5.4 is published before R43.2 lands, a
     one-line pull request moves `SELF_PIN` to v1.5.4's commit, under its comment's own rule,
     so that #234 closes on the next nightly.

  **STATUS 2026-10-21, measured in the owner's session before this spec was written:**
  - **The re-lock.** The recipe's flags plus `--upgrade-package aiohttp --upgrade-package
    certifi` moved aiohttp 3.14.3 to 3.14.5 and certifi 2026.7.22 to 2026.10.19. yarl moved
    from 1.24.5 to 1.25.1, because every fixed aiohttp requires `yarl>=1.25.1`. Nothing else
    moved, and the asteval override held.
  - **`check_package`:** all four versions exist and none is flagged, against the index of
    2026-10-21.
  - **The acceptance set:** `scripts/acceptance.py --generate --only 6` with `SELF_PIN` at
    `d0417c4` fails with the same four Findings. With `SELF_PIN` at the fix commit it passes,
    with 0 blocking.
  - **The suites:** 2,343 passed and 8 skipped, after the image guard was re-run against
    `valvur:dev`. `-m e2e` against `valvur:dev`: 70 passed, 6 skipped.

  **STATUS 2026-10-23/24:** ✅ behaviours 1 and 2. Behaviour 3 waits for 1.5.4.
  - **Signed by cherry-pick, not amended.** Auto mode refused `git commit --amend` as
    destructive. `698b21e` was cherry-picked onto `origin/main` on a new branch,
    `fix/checkov-lock-aiohttp-certifi-signed`, which signs a new commit and rewrites nothing.
    It opened as #235.
  - **GitPython, found by the pull request's own gate.** #235's self-scan release gate
    (N2.5) found CVE-2026-114145 (GHSA-83vg-56qc-22m7, high), published 2026-10-22 at 16:41
    UTC, against GitPython 3.1.62. A second commit, `af7f82c`, moved it to 3.2.1, which
    Checkov 3.3.22 accepts (any GitPython below 4); nothing else in the lock moved. On
    2026-10-23, after `valvur update` and a forced database refresh, the `offline` profile
    still did not know the advisory. Only `--profile full` (OSV.dev) found it, which is what
    CI's gate runs (design.md §4).
  - **Landed** on 2026-10-24 at 06:36:40 UTC, by fast-forward, as `1cc920a` and `af7f82c`.
    `ci` passed on `main` (run 40070884696), and Dependabot's alerts #5 to #12 closed when
    GitHub re-read the lock.
  - **Behaviour 3:** 1.5.4 is prepared on `release/1.5.4`. The `SELF_PIN` move ships in
    `docs/1.5.4-published`, after 1.5.4 is published.
  - **Behaviour 3, 2026-10-25:** after 1.5.4 was published at `5c8a7a4`, `SELF_PIN` moved to
    that commit in `main`'s `c298b6d` (#245, `docs/1.5.4-published`), and `acceptance` on `main`
    passed 8 of 8 (run 40183393214); #234 closed. R42's pull request had carried the same move
    while #245 was unpushed; on the rebase it gave way to `main`'s. R43.2 then removes the pin.
  - **Ticked 2026-10-24 with behaviour 3 recorded as waiting**, as R21.3's smoke run was
    (D61h), so that `build_status.py` does not send every resuming session back to it: the
    release is the owner's (§3), and R43.2 removes `SELF_PIN` in any case.

  _Requirements: none here. It closes the incident the requirements answer._

- [x] **R42.3** **Dependabot stays out of the Checkov lock** (D81p). Behaviours:
  1. `.github/dependabot.yml`'s `pip` and `uv` entries carry `exclude-paths` naming
     `requirements-checkov.in`, `.overrides` and `.txt`. A new test holds it, and the comment
     says why: #231 and #236 came from `uv`, #232 and #237 from `pip`.
  2. `scripts/dependabot_auto_merge.py` leaves for the owner any pull request that changes
     `requirements-checkov.*`, naming why. Its existing twenty-one tests still pass.
  3. **The live check:** Dependabot's next weekly run opens no pull request that touches those
     files, recorded with its date. If it does, D81p's fallback applies: the files move to
     `locks/checkov/` as a new task, the next free ID in R42, with the Dockerfile,
     `prepare_release.py`'s `MACHINERY`, the tests and the documents moving with them.

  **The baseline, 2026-10-24:** without `exclude-paths`, Dependabot rebuilt the lock's pull
  requests within minutes of `main` moving. #235 landed at 06:36 UTC; at 06:39 Dependabot
  closed #231 and #232 itself and opened #236 (`uv`) and #237 (`pip`), the same re-lock
  (asteval 1.0.6, the `win32` markers dropped) with auto-merge on. Only their red checks
  held them. Both were closed with `@dependabot close` the same day.

  **STATUS 2026-10-24:** ✅ 1 and 2; 3 waits for R42 to land, since Dependabot reads its
  configuration from `main` alone.
  - `.github/dependabot.yml`'s `uv` and `pip` entries name the three files under
    `exclude-paths`, with the four pull requests in the comment. The `pip` entry is left with
    zizmor's lock, and its group is renamed from `checkov` to `zizmor`.
    `tests/test_checkov_lock_one_writer.py` holds both entries, line by line.
  - `scripts/dependabot_auto_merge.py` refuses a pull request that changes any of the three,
    naming the file and the recipe. Of its twenty-one tests, twenty pass unchanged. The first
    took #200's shape, the Checkov lock and its input, as its example of a pull request that
    may land itself, which is exactly what this task reverses, so it now uses zizmor's lock and
    `uv.lock`, and its docstring says why.
  - **Behaviour 3, waiting:** the first weekly Dependabot run after R42 lands, recorded here with
    its date. Requirement 4 is defined as N3.7.

  _Requirements: 4.1, 4.2_

- [x] **R42.4** **The lock is what its recipe writes**. Behaviours:
  1. **Measure first:**
     - Does `scripts/lock-checkov.sh` with `--no-build` reproduce today's lock byte for byte?
       This needs pypi.org, which `src/valvur/egress.py` names.
     - Which uv does CI's `setup-uv` install, read from a CI log, and where does it take a
       pinned version from?
  2. The recipe passes extra arguments through after its own and keeps `--no-build`. It is
     tested with small wheels built in `tmp_path`, through `--no-index --find-links`.
  3. The uv version is pinned in the one place both `setup-uv` and the Mac read. A test holds
     every `setup-uv` step to it.
  4. `.github/workflows/lock.yml` runs on `pull_request` for the recipe's paths: the recipe,
     then `git diff --exit-code requirements-checkov.txt`. It has `permissions: {}` with the
     job's `contents: read` and pinned actions, and zizmor finds nothing. A test holds its
     shape.
  5. **Proof:** the check is green on R42's pull request. Run locally, its command fails on a
     copy of the tree whose lock pins asteval 1.0.6, and on one whose markers were stripped.

  _Requirements: 4.3, 4.4, 4.5, 4.6_

  **STATUS 2026-10-24:** ✅ 1 to 5, the pull request's half of 5 recorded at R42's exit.
  - **Measured, `--no-build`:** the recipe with `--no-build` rewrites today's lock byte for
    byte, under uv 0.11.32 (this VM's) and under uv 0.13.5. With no lock to prefer, 0.13.5
    moves beartype, certifi, charset-normalizer and more, so the existing lock as uv's
    preference is what keeps a re-lock to the packages named.
  - **Measured, CI's uv:** `astral-sh/setup-uv` v10.2.0 looks for a version in `uv.toml`, then
    `pyproject.toml`, and finding none installs the latest: 0.13.5, in `ci`'s run 40070884696
    on `main` that morning. `pyproject.toml` now names `[tool.uv] required-version = "==0.13.5"`,
    which uv itself enforces on the Mac and in a session, and which every one of the 17
    `setup-uv` steps reads from its checkout; a test holds that none names a version of its own.
    The Mac needs uv 0.13.5 (`uv self update 0.13.5`) from this commit on.
  - **The recipe** prints `uv --version`, adds `--no-build`, and passes `"$@"` after its own
    arguments. `tests/test_checkov_lock_recipe.py` builds wheels in `tmp_path` and resolves
    through `--no-index --find-links`: a constraint reaches uv, the existing lock is kept until
    `--upgrade-package` names a package, and an sdist-only package is refused by name.
  - **`.github/workflows/lock.yml`:** `pull_request` on the recipe's paths, `permissions: {}`,
    the job's `contents: read`, pinned actions, one run per pull request; zizmor at the auditor
    persona finds nothing (it first asked for the concurrency group).
  - **Proof, locally:** the check's command exits 1 on a copy whose lock pins asteval 1.0.6,
    and on one whose `win32` markers were stripped; on the unchanged lock it exits 0.

- [x] **R42.5** **A watchdog over the scheduled workflows** (D81s, amendment 1). Behaviours:
  1. **Measure first:** every workflow with a `schedule:`, its crons and its longest gap
     between two cron times. For each, the start delay of its last 30 scheduled runs, from
     `run_started_at` against the cron time, read from the Actions API. (The nightly has
     been starting about 5 hours after its 03:37 UTC cron.) The STATUS records the table and
     the margin D81s gives.
  2. `scripts/watchdog.py`, against the Actions API and issues faked in the tests:
     - a last scheduled run that failed, with no open issue, gives one issue to open;
     - one that failed with its issue open gives a comment, never a second issue;
     - no scheduled run within the gap plus the margin gives an `overdue` issue;
     - a pass closes the open issue, naming the run;
     - a workflow without `schedule:` is never read.
  3. **The incident replayed:** `refresh.yml`'s runs of 2026-10-12 and 2026-10-19, from
     their recorded API answers, are failures that filed no issue. Kept as a regression test.
  4. `.github/workflows/watchdog.yml`: daily at 06:47 UTC, with a checkout that always runs,
     `permissions: {}` and the job's `actions: read` and `issues: write`, pinned actions and
     no expression inside `run:`. zizmor finds nothing, and a test holds its shape.
     `tests/test_ci_builds_once.py`'s test that every local action has a checkout that always
     runs (1.5.4) holds it too.
  5. `acceptance.yml` checks the watchdog's own last run by the same rule.
  6. **Proof:** a dispatch on the build branch with `dry_run=true` lists what it would file,
     and files nothing.

  _Requirements: 15.1 to 15.6_

  **STATUS 2026-10-24:** ✅ 1 to 6, behaviour 6 by a dry run against the live API, since GitHub
  dispatches only a workflow already on `main`.
  - **Measured,** from `GET /repos/MaverickHQ/valvur/actions/workflows/<file>/runs
    ?event=schedule&branch=main` (the API filters by event, so D81s's fallback is not needed):
    start delay is `run_started_at` against the cron time before it.

    | workflow | cron (UTC) | longest gap | scheduled runs read | median delay | longest delay |
    |---|---|---|---|---|---|
    | `acceptance.yml` | `37 3 * * *` | 24 h | 25 | 6.4 h | 7.7 h |
    | `fuzz.yml` | `29 3 * * *` | 24 h | 20 | 5.7 h | 7.7 h |
    | `index.yml` | `23 3 * * *` | 24 h | 30 | 6.4 h | 7.7 h |
    | `corpus.yml` | `17 6 * * 1` | 168 h | 6 | 7.5 h | **9.0 h** |
    | `eval.yml` | `47 4 * * 1` | 168 h | 3 | 7.1 h | 7.7 h |
    | `refresh.yml` | `23 5 * * 1` | 168 h | 3 | 7.0 h | 7.9 h |
    | `retention.yml` | `17 4 * * 1` | 168 h | 4 | 7.1 h | 7.6 h |
    | `scorecard.yml` | `23 5 * * 2` | 168 h | 3 | 6.7 h | 7.4 h |
    | `mutation.yml` | `41 5 * * 3` | 168 h | 2 | 4.9 h | 4.9 h |

    D81s's margin is twice the longest, 18 hours (over its floor of 12): `MARGIN_HOURS`.
  - **`scripts/watchdog.py`**, standard library only, reads the crons line by line and the
    runs and issues through the REST API (`GITHUB_API_URL`, `GH_TOKEN`). Its 19 tests run it
    against GitHub's API on loopback (`tests/fake_github.py`): a failure opens one issue,
    `watchdog: <file>`, naming the run and its date; a second comments; a daily cron is overdue
    after 42 hours and not at 41.98; a pass closes the issue naming the run; a pass with no issue
    writes nothing; a workflow without `schedule:` is never read; a 404 means never run.
  - **The design said each finding goes through `file-issue`.** One composite call per title
    cannot loop over a list the script finds, so the script keeps the issues itself, by
    `file-issue`'s rule (one open issue per exact title, a comment after, a close naming the
    run).
  - **The incident replayed:** `refresh.yml`'s scheduled runs as the API answered on 2026-10-24
    (`tests/fixtures/watchdog/refresh-runs-2026-10-24.json`), seen at 2026-10-12 15:00 and
    2026-10-19 12:00, each open the issue nobody filed, naming runs 38254221059 and 39240320485.
  - **`watchdog.yml`:** daily at 06:47 UTC, `workflow_dispatch` with `dry_run`, `permissions: {}`
    and the job's `actions: read` and `issues: write`, its checkout first with no `if`, pinned
    actions, nothing spliced into `run:`. Its own failure files `watchdog: watchdog.yml` through
    `file-issue`, which the constraint suite asks of every scheduled workflow
    (`test_a_scheduled_workflows_failure_becomes_an_issue`, restated: its set gains
    `watchdog.yml`, and `permissions: {}` counts as no more than read), and a pass closes it,
    as `test_issues_close_themselves.py` asks. zizmor's two findings, at either persona, are a
    low `self-repository` on each of those steps, which it reports on every workflow that calls
    a local action (`acceptance.yml` had three before this task). `docs/MAINTENANCE.md`'s
    routine names the workflow, as its test asks. The 1.5.4 test of every local action's
    checkout is not on this branch yet; this checkout is the first step, with no `if`.
  - **The nightly watches the watchdog:** `acceptance.yml` gains a job, `--only watchdog.yml`,
    with the same two grants, `--dry-run` on a pull request, and its own failure filed and closed. zizmor's
    low findings on the file rise from three to five, both that same `self-repository`.
  - **Proof, a dry run against the live API** (`GH_TOKEN` of the session, 2026-10-24 ~20:00 UTC):
    `would open: watchdog: acceptance.yml` (red since 2026-10-20, #234), `would open: watchdog:
    refresh.yml` (its failure of 2026-10-19), `would open: watchdog: watchdog.yml` (never run),
    and nothing filed. On the day R42 lands, the nightly may open `watchdog: watchdog.yml` before
    the watchdog's first run; that run's pass closes it the next night. Requirement 15 is N3.8.

  **STATUS 2026-12-24, amended: a workflow new on `main` is given its first gap.**
  `health.yml` landed on 2026-12-12 at 20:48 UTC, the watchdog ran at 22:45, before the
  workflow's first cron time had come, and filed `watchdog: health.yml` (#333), open until
  2026-12-15. A workflow with no scheduled run is now read once more,
  `GET /actions/workflows/<file>`, for its `created_at`, and is overdue only when its
  longest gap and the margin have passed since then; the finding then says since when.
  **Measured 2026-12-24:** the API gives `health.yml` and `imports.yml`
  `2026-12-12T20:48:39.000+00:00`, the landing's own time, and `mutation.yml`
  `2026-10-09T09:35:08.000+01:00`, with an offset, so the time is printed in UTC. A
  workflow the API answers 404 for is overdue as before, and one that has ever run on its
  schedule is judged from its last run and never read a second time. A dry run against
  the live API that day lists the three open findings (`acceptance.yml`, `corpus.yml`,
  `eval.yml`) and nothing else. Not measured: a workflow a pull request can start is known
  to GitHub from its first pull request, before it lands, so its first gap may be shorter.

### Phase R43: the nightly judges valvur, not the calendar

- [x] **R43.1** **An advisory's publication date on its Finding** (D81o). Behaviours:
  1. Trivy's adapter carries `PublishedDate` as `Dependency.advisory_published`, normalised to
     `YYYY-MM-DDTHH:MM:SSZ`, from a fixture that has the field. Recapture one if none does,
     as `docs/MAINTENANCE.md` describes.
  2. OSV-Scanner's adapter carries `published`.
  3. When both Scanners report a Finding, the earlier date is kept.
  4. An absent or unparseable date gives `""`.
  5. Every fixture Finding's Fingerprint is unchanged, compared before and after.
  6. `findings.json` carries the field. Measure whether the contract tests treat an addition as
     a `schema` bump, and record the answer.
  7. `-m e2e` against `valvur:dev`: a scan of the acceptance set's dependency repository
     carries dates.
  8. **The Score:** `scripts/eval.py --tracks <the tracks Trivy and OSV-Scanner reach>
     --compare`, with every track unchanged. The STATUS gives each delta. If a track moves,
     D81o's fallback applies.

  _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5_

  **STATUS 2026-10-24:** ✅ 1 to 8, in a cloud session (D61).
  - **No recapture needed:** both golden fixtures carry the dates, `trivy-0.75.0.json`'s
    `PublishedDate` (with milliseconds, `2022-12-24T04:15:08.787Z`) and
    `osv-scanner-2.6.0.json`'s `published`.
  - `Dependency.advisory_published`, normalised by `findings.advisory_date` to
    `YYYY-MM-DDTHH:MM:SSZ` in UTC, `""` for an absent or unreadable date; the merge keeps the
    earlier of two (`_earlier_advisory`), so an advisory's age is never understated.
  - **Fingerprints, before and after:** the 40 Fingerprints of the broken fixture's Trivy and
    OSV-Scanner scan, measured before the field existed, are the same 40 with the dates and with
    every date stripped from both fixtures.
  - **The schema, measured:** the contract tests (`test_contract.py`, `test_findings_json_*`)
    pass unchanged and none treats an added field as a bump; `artifacts.py` already records
    `generation`, `groups` and `cwe` as additions to schema 1. So `findings.json` stays schema
    1, and the field is documented on `Dependency`, where the rest of the schema is, and as F5.11.
  - **e2e** against `valvur:dev` built from this branch by `scripts/cloud_image.py`
    (`tests/test_advisory_published_e2e.py`): a scan of the acceptance set's `2-lockfiles`
    gives every dependency vulnerability a date. 1 passed.
  - **The Score,** `--tracks dependencies,package-reality --compare`: dependencies 100.0 and
    package-reality 100.0, each Δ 0 against the baseline; D81o's fallback is not needed.

- [x] **R43.2** **`6-self` is the latest release** (D81c). Behaviours:
  1. Generation archives `git describe --tags --abbrev=0 --match 'v[0-9]*'`. It is tested on a
     temporary repository with two tags and a commit after the second.
  2. With no tag reachable, generation raises and names the cause.
  3. The report names the tag and its commit.
  4. `SELF_PIN` is gone, and a test refuses a forty-hex literal on `6-self`'s path.
  5. **Measured on this Mac:** `scripts/acceptance.py --generate --only 6`, its tag and its
     blocking count. Until 1.5.4 is published, the latest tag is v1.5.3, whose lock has the
     advisories 1.5.4 fixes: the four in requirements.md's table, GitPython's, and the five
     medium and low ones in aiohttp. They are past the window by then, so the high and
     critical ones block. Record that as it is.

  _Requirements: 1.1, 1.2, 1.3, 1.4_

  **STATUS 2026-10-24:** ✅ 1 to 5.
  - `self_at_release(root, repo=REPO)` replaces `self_at_pin`: `git describe --tags --abbrev=0
    --match 'v[0-9]*'`, then `git archive <tag>`, and `expected.toml`'s `[run]` gains `tag` and
    `commit`. With no tag it raises, naming the cause and the fix (a checkout needs
    `fetch-depth: 0`, which `acceptance.yml` has). Tested on a temporary repository with two
    release tags, a commit after the second and a non-release tag on it.
  - The report says `6-self scanned <tag> (<commit>)` under the table, and `report.json` gives
    `release: {tag, commit}`. `SELF_PIN` is gone, and a test refuses a forty-hex literal in
    `self_at_release`. Requirement 1 is N4.5.
  - **Measured on this VM**, `scripts/acceptance.py --generate --only 6`: `6-self scanned v1.5.3
    (1434c44)`, FAIL with 5 blocking, the high and critical ones in v1.5.3's lock that 1.5.4
    fixes: CVE-2026-111064, CVE-2026-111066 and GHSA-2g87-pp6c-29x5 (aiohttp),
    GHSA-6q48-6c7w-9gw2 (certifi, critical) and CVE-2026-114145 (GitPython). The six others
    are medium, low or unknown: CVE-2026-111065, -111748, -111750, -111749, -111063 and
    PYSEC-2026-4320. Recorded as it is: they are past the window, so R43.3 does not hide them.

- [x] **R43.3** **The healing window** (D81b). Behaviours, on Results Folders written by the
  test:
  1. In a repository with `healing_window_hours = 48`, a dependency vulnerability Finding whose
     advisory was published an hour before the Scan Run is `healing`, not blocking.
  2. One published 49 hours before blocks.
  3. One with no date blocks.
  4. A `MAL-` one blocks, however young.
  5. A young secret or static-analysis Finding blocks: the window is for dependency
     vulnerabilities alone.
  6. A repository without the key is judged as today.
  7. The report has a `healing` column, and `report.json` has the field.
  8. `6-self`'s `expected.toml` sets 48.

  _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7_

  **STATUS 2026-10-24:** ✅ 1 to 8, in `tests/test_acceptance_healing.py`, on Results Folders the
  test writes.
  - **Against when the scan started, not `run.json`.** design.md §1 measures the age against
    the Scan Run's start in `run.json`, which records no time (read from a real one: `kev_catalog`
    and `epss_scored` are dates of data, not of the run). Adding one would change a product
    artifact for the harness's sake, so `run_repo` reads the clock before it scans and passes
    it to `judge` as `scanned_at`, the clock by default.
  - Healing: a Finding with a `dependency` whose `advisory_published` reads, is under the window
    and not in the future, and whose rule and aliases name no `MAL-` entry and which is not
    `valvur.dependency.malicious`. An hour old is healing, 49 hours blocks, no date, `soon` or a
    date after the scan block, a secret and a static-analysis Finding block, and a repository
    without the key is judged as before.
  - The report's table gains a `healing` column, and `report.json` a `healing` list of
    "rule at path (severity), <n> h old". `6-self`'s `expected.toml` sets 48, and no other
    repository sets a window. Requirement 2 is N4.6.
  - On 2026-10-24, `6-self` at v1.5.3 would have nothing healing: its five blocking advisories
    were published from 2026-10-19 17:07 to 2026-10-22 16:41 UTC (`advisory_published` in
    R43.2's scan), and the youngest, GitPython's, was about 51 hours old at the scan.

- [x] **R43.4** **The image, scanned as it ships** (D81t, amendment 2). Behaviours:
  1. **Measure first, the positive control:** design.md §10's command against the published
     `ghcr.io/maverickhq/valvur:1.5.3` reports OpenSSL's fixes in 3.5.7 and 3.5.8, musl's
     CVE-2026-107891, xz's CVE-2026-34743, zlib's CVE-2026-85091, and CVE-2026-111943 in the
     Go binaries' standard library. If it misses one, D81t's fallback applies. The STATUS
     records each, and how long the check takes on each architecture. (On 2026-10-24 these
     were measured by hand, with an Alpine secdb comparison and a Go build-information
     reader, kept with the handover.)
  2. `scripts/image_gate.py`, on recorded Trivy output:
     - a vulnerability with a fixed version blocks;
     - one listed in `.github/image-accepted.yaml` with an expiry ahead does not;
     - an entry without an expiry, or past it, is refused, naming it;
     - one with no fixed version is reported and does not block;
     - input it cannot read exits 2.
  3. A test holds that nothing in the tree writes `.github/image-accepted.yaml`.
  4. A `ci.yml` job after "the image, built once", on both architectures, loads the run's
     image and runs the check with no network and the run's database. It is not a required
     check; §3 holds that choice for the owner.
     `tests/test_ci_builds_once.py`'s count of image builds is unchanged.
  5. `release.yml` runs it on the staged image before `promote`. The nightly runs it against
     the latest published image.
  6. Its JSON is uploaded as an artifact, which `observe` reads as its second input (R44.6).
  7. No document claims image scanning for users. A test reads the README and `docs/` for
     it, and the ROADMAP's *being considered* row stays.
  8. **Proof:** the job is green on R43's pull request, with the Alpine 3.24 base and every
     unfixed finding listed. Behaviour 1 is its red.

  **Exit:** the acceptance set on both lanes, with the `healing` column, and the image check
  green on the phase's pull request.

  _Requirements: 16.1 to 16.7_

  **STATUS 2026-10-24:** ✅ 1 to 7; 8, the pull request's run, recorded at R43's exit.
  - **The positive control, measured** on this VM against the published
    `ghcr.io/maverickhq/valvur:1.5.3`, with design.md §10's command plus `--cache-backend memory`
    (the database is mounted read-only, and Trivy otherwise writes its cache there) and
    `--skip-java-db-update`. 208 vulnerabilities, 203 with a fixed version. Every one of the
    five is there, so D81t's fallback is not needed:
    - OpenSSL: 25 CVEs, on `libssl3` and `libcrypto3` 3.5.6-r0, fixed in 3.5.7-r0 and 3.5.8-r0;
    - musl's CVE-2026-107891 (1.2.5-r12, fixed in 1.2.5-r13, `musl` and `musl-utils`);
    - xz's CVE-2026-34743 (`xz-libs` 5.8.1-r0, fixed in 5.8.3-r0);
    - zlib's CVE-2026-85091 (1.3.2-r0, fixed in 1.3.2-r1);
    - CVE-2026-111943 in the standard library of all four Go Scanners: gitleaks (Go 1.24.13),
      osv-scanner (1.27.0), syft (1.26.8) and trivy (1.27.1), fixed in 1.26.10 and 1.27.3.

    Its time here: 3.1 s on amd64, the first run. On #244's CI, the scan step took 0.89 s on amd64
    and 0.64 s on arm64.
  - **The image on Alpine 3.24** (#241's base, built here): 0.9 s, and no OS package blocks.
    131 still block, so the check will be red until the owner decides:
    - 125 are in the Go Scanners' binaries: their standard library and `golang.org/x/*`
      modules (52 high in all, gitleaks the most, at 69). That is R47's ground, or a Scanner
      release built with a newer Go.
    - 6 are in the base image's own `pip` 25.0.1 (CVE-2025-8869, CVE-2026-13346, -3219, -6357,
      -8643, -1703; medium and low).
    - 5 have no fix: ecdsa's CVE-2024-23342 and GO-2026-5932 in four binaries.
  - **`scripts/image_gate.py`**, standard library only, on Trivy's recorded answer
    (`tests/fixtures/image-gate/trivy-rootfs-1.5.3.json`, trimmed to the fields it reads):
    - a fixed version blocks, exit 1;
    - an entry in `.github/image-accepted.yaml` with an expiry ahead accepts;
    - one without an expiry, or past it, is refused by name and accepts nothing;
    - no fixed version is reported and passes;
    - an unreadable scan or accepted file exits 2;
    - `--out` writes `{blocking, accepted, unfixed, refused}`.

    The accepted file is a list under `accepted:` read line by line. It does not exist yet:
    §3's row is the owner's. A test holds that no script, source file or workflow writes it.
  - **Where it runs:**
    - `ci.yml`'s `imagegate`, "the image, scanned as it ships (amd64/arm64)", after "the
      image, built once". It loads that run's image, takes `valvur update`'s database and
      uploads `image-gate-<arch>`. It is not in `ci_verdict.REQUIRED`, and the image builds
      stay at three (`test_ci_builds_once.py`).
    - `release.yml`'s `artifact` job, both architectures, on the staged image by digest, before
      `promote`, which needs `artifact`. **A release after R43 lands stops there** until the
      Go Scanners move or the owner accepts their findings.
    - `acceptance.yml`'s `image` job, nightly against `ghcr.io/maverickhq/valvur:latest`, which
      files and closes its own issue.
  - **No document offers image scanning:** a test reads the README and `docs/*.md` for it, and
    holds the ROADMAP's *being considered* row. zizmor's only new findings are two low
    `self-repository` notes on `acceptance.yml`'s new `file-issue` steps.
  - **Behaviour 8, on #244's CI (head `9d25a7f`):** both legs ran and were red, as expected,
    with the same verdict: 192 blocking, 0 accepted, 5 with no fix. On this branch's Alpine 3.22
    base, 61 are OS packages, 125 are in the Go binaries and 6 are `pip`. The Alpine 3.24 base
    (#241) removes the 61. The green the task names waits for the Go Scanners' releases, or for
    the owner's entries in `.github/image-accepted.yaml` (§3).
  - `test_issues_close_themselves.py`'s step parser let a job-level `if:` leak into the step
    before it; a step now ends where the next job begins. Requirement 16 is N2.7.

  **The build's summary, 2026-10-24** (the first half, R42 and R43, in one cloud session under
  D61). Nine tasks ticked; R42.2's behaviour 3, R42.3's live check and R43.4's pull-request
  run are recorded as waiting.
  - **What changed:**
    - the build reads every spec's list (N3.6);
    - the Checkov lock has one writer, its recipe, checked by `lock.yml`, with uv pinned to
      0.13.5 (N3.7);
    - a watchdog keeps one issue per failed or overdue scheduled workflow (N3.8);
    - dependency Findings carry `advisory_published` (F5.11);
    - `6-self` is the latest release (N4.5), with a 48-hour healing window (N4.6);
    - the image is scanned as it ships (N2.7).
  - **Measured at each exit** (`docs/acceptance/r42.md`, `r43.md`): the Score 74.1, every track at
    its baseline; the acceptance set 7 of 8, `6-self` red on the advisories 1.5.4 fixes.
  - **Pull requests:** R42 is #242 and R43 is #244, stacked on it. Both land after 1.5.4. The
    base move they need for a green image gate is #241, carried into `release/1.5.4`.
  - **Left for the owner,** in §3:
    - the scope of R44 and R45, which is ready now;
    - the image's accepted findings, or Scanner releases built with a newer Go, before the next
      release from a `main` that holds R43;
    - making `lock.yml` and the image check required, both optional;
    - dispatching `eval.yml` on the R42 and R43 branches for the Linux Score lane;
    - the Mac lane (D61a): one run of the acceptance set and the Score over the landed stack,
      and `uv self update 0.13.5`.
  - **The executor stops here,** as §0's item 7 says. R44 onward waits for the owner.

### Phase R44: the Checkov lock heals itself

- [x] **R44.1** **Measure first** (D81e, D81k). Behaviour: the STATUS records each of these:
  1. **Provenance:** for each package in the lock, whether its locked version's distributions
     carry a PyPI provenance attestation, and from which publisher. The same for aiohttp
     3.14.5, certifi 2026.10.19 and yarl 1.25.1. They are read from pypi.org's integrity API.
  2. **The recipe:** R42.4's answer on `--no-build`, and the uv it ran.
  3. **Replaying the incident:** on a copy of `1434c44`'s lock, `--upgrade-package` with a
     `--constraint` file of the three pins writes `698b21e`'s lock byte for byte. (It does
     not, by three annotation lines: the STATUS says what does.)
  4. **Rulesets:** the repository's rulesets for tags and branches, from `gh api
     repos/MaverickHQ/valvur/rulesets`, and whether `v*` tags are restricted. This answers
     §3's row.

  **STATUS 2026-11-22:** ✅ 1 to 4, measured on the owner's Mac.
  - **Provenance,** from pypi.org's integrity API for every file of each locked version: of
    the lock's 97 packages, 39 have an attestation on every file, each from one GitHub
    workflow of the project's own repository, and 58 have none. No package is attested in
    part. aiohttp 3.14.5 (`aio-libs/aiohttp`, `ci-cd.yml`), certifi 2026.10.19
    (`certifi/python-certifi`, `release.yml`) and yarl 1.25.1 (`aio-libs/yarl`, `ci-cd.yml`)
    are attested, so on 2026-10-21 certifi would have been `young-attested`. Checkov itself
    is attested (`bridgecrewio/checkov`, `build.yml`). Without one:
    aiomultiprocess==0.9.1, annotated-types==0.8.0, asteval==1.0.10,
    bc-detect-secrets==1.5.52, bc-jsonpath-ng==1.6.1, bc-python-hcl2==0.4.3,
    beautifulsoup4==4.15.0, boolean-py==5.0, boto3==1.35.49, botocore==1.35.99,
    cached-prop
  - **The recipe:** R42.4 found that `--no-build` rewrites the lock byte for byte, under uv
    0.11.32 and 0.13.5. The Mac and CI are on uv 0.13.7 today.
  - **The incident replayed,** under uv 0.13.7 on a copy of `1434c44`'s lock: with the three
    pins in a `--constraint` file the result has `698b21e`'s packages, versions and hashes,
    and differs from it in three `# via -c pins.txt` lines. With each pin on the option,
    `--upgrade-package aiohttp==3.14.5` and so on, it is `698b21e`'s lock byte for byte. So
    the heal passes its pins that way, and design.md is corrected.
  - **Rulesets:** one, *release tags* (24016563), active on `refs/tags/v*`: creation, update
    and deletion restricted, signatures required, one bypass actor. `v*` tags are
    restricted, so §3's row stands: the App becomes a bypass actor for tags alone. `main`
    has classic protection: 8 required checks, signatures, linear history, enforced for
    administrators.

- [x] **R44.2** **The plan** (D81d, D81e). Behaviours, against `tests/fake_registry.py`
  extended with PyPI's JSON and integrity endpoints, and with small wheels:
  1. One Finding with a fix past the cooldown: the newest fixing version past the cooldown, in
     the same major.
  2. A fix younger than the cooldown, at least 24 hours old, attested by the replaced
     version's publisher: `young-attested`.
  3. Under 24 hours old, unattested, or from a different publisher: escalated as
     `young-unattested`.
  4. No `fixed_version`: `no-fix`.
  5. Fixes only in the next major: `major`.
  6. A floor the resolution forces, such as yarl under aiohttp, is pinned by the same rule.
  7. A package added by the resolution gives `new-package`. Checkov moving gives `checkov`.
  8. A moved version that `valvur check` flags gives `check-failed`. This runs the real CLI
     against a small Name Index and malicious list in a temporary `VALVUR_CACHE`.
  9. Several Findings on one package: the highest `fixed_version` is the floor.
  10. No Findings: an empty plan, and nothing else written.
  11. **The incident replayed:** 2026-10-21's Findings, with PyPI faked at the real upload
      times, give aiohttp 3.14.5 and yarl 1.25.1 by cooldown. certifi 2026.10.19 is
      `young-attested` or escalated, as R44.1 found. It is kept as a regression test.

  _Requirements: 5.1 to 5.8, 6.1, 6.2, 6.3_

  **STATUS 2026-11-22:** ✅ 1 to 11, in `scripts/heal.py plan` and `scripts/pypi_facts.py`,
  17 tests in `tests/test_heal_plan.py`.
  - **Each fix is re-locked alone** by the recipe, in a scratch copy of the tree, so a floor
    is attributed to the fix that forced it and a fix that cannot land does not hold back
    the others. A forced package is chosen among the versions that resolve.
  - **Measured: uv reads no `UV_NO_INDEX`.** With it set, uv resolved `requests` from
    pypi.org. The tests keep uv off the index with a configuration file named by
    `UV_CONFIG_FILE`, which holds `no-index` and the directory of wheels.
  - **Added: no Name Index is no plan.** Without an index `valvur check` answers `unknown`
    and exits 0, which a heal would have taken for a pass. The plan reads each verdict,
    and exits 2 naming the version that could not be checked.
  - **Added: a Finding in Checkov itself** is escalated as `checkov`, as a fix that would
    move it is. Pre-releases and yanked versions are never offered.
  - **9 and 10 were green when written,** and each was seen red against a break made by
    hand: the floor taken as the lowest fix, and Findings at `uv.lock` read as the lock's.
  - **The incident replayed** with PyPI's real facts, read on 2026-11-22: aiohttp 3.14.5
    (uploaded 2026-10-11) and yarl 1.25.1 (2026-09-15) by cooldown, certifi 2026.10.19
    (2026-10-20T02:24Z, 28 hours old at 06:41 on the 21st) as `young-attested` by
    `certifi/python-certifi`'s `release.yml`, which attested 2026.7.22 too. It is
    `698b21e`'s three moves. OSV now names certifi 2026.10.18 as that advisory's fix; with
    that floor the rule would have taken 2026.10.18, also young and attested.

- [x] **R44.3** **The proposal**. Behaviours:
  1. `heal.py apply` runs the recipe with the plan's pins and refuses a result where an
     unplanned package moved.
  2. It adds one `### Security` item per package under `[Unreleased]`.
  3. The commit message and its trailers, as design.md's data model gives them.
  4. `heal.py verify` accepts a correct artifact. It refuses a third file, an unplanned move,
     and a lock it cannot parse.
  5. `scripts/signed_push.py` accepts `heal/<date>-<hash>`, and still refuses `main`, tags and
     any other branch.
  6. The pull request's body carries the plan, asserted on its fields.

  _Requirements: 7.1, 7.2, 7.3, 7.5, 7.6_

  **STATUS 2026-11-22:** ✅ 1 to 6, in `scripts/heal.py` (`apply`, `verify`, `body`) and
  `scripts/signed_push.py`; 18 tests in `tests/test_heal_apply.py` and 12 in
  `tests/test_heal_signed_push.py`.
  - **`apply` writes apart,** into `--out`, never into the tree, and prints the commit's
    message. A headline over 72 characters counts its fixes instead of naming them.
  - **`verify` reads the artifact as data,** with no uv on the path. Beside the three
    refusals the task names it refuses a file that is a link, a pin with no hash, a planned
    move that was not made, and a CHANGELOG that is not the tree's with the plan's items.
    Its reading of the lock is strict: a line is a pin, a hash or an indented comment, which
    are the three shapes the real lock's 2,211 lines have, so an option or a URL in a lock
    is refused by its line number.
  - **Found: `signed_push.py` restated only the headline.** A heal commit would have
    reached GitHub without its `Heal-Pin` trailers, which the policy reads. It now restates
    the body too, and a release commit, which has none, is restated as before.
  - **Added: the body's cells are neutralised.** A publisher's repository and workflow are
    text the package's author chose. Anything in a cell that could be Markdown, or `#` with
    a number after a closing keyword, is replaced.
  - Behaviour 5 of Requirement 7 (an open heal pull request is rebuilt, never doubled) is
    the workflow's, in R44.6.

- [x] **R44.4** **The policy**. Behaviours, through `heal_policy.py lock`, with
  `gh pr view`'s JSON on stdin, the pull request's two files given as data, and resolution
  that is real and hermetic:
  1. A heal pull request exactly as the recipe makes it: 0.
  2. A third file: 1.
  3. A commit not by the App, unsigned, or without `Heal-Pin`: 1.
  4. A lock one byte different, such as asteval at 1.0.6, a hash dropped or a marker dropped:
     1.
  5. A new package name, a major version, or Checkov moved: 1.
  6. CHANGELOG lines removed, or added outside `[Unreleased]`: 1.
  7. Input it cannot read: 2.
  8. It reads only the two named files. A script planted beside them in the data directory is
     never run.

  _Requirements: 8.1, 8.2, 8.6_

  **STATUS 2026-11-22:** ✅ 1 to 8, in `scripts/heal_policy.py lock`, 27 tests in
  `tests/test_heal_policy.py`.
  - **The input is not `gh pr view`'s alone.** Its `commits` name authors and no committer,
    and say nothing of the signature. The policy reads `files` as `gh pr view --json files`
    gives them and `commits` as GitHub's REST API lists a pull request's
    (`repos/<repo>/pulls/<n>/commits`): `author.login`, `committer.login` and
    `commit.verification.verified`. R44.6's `judge` job composes the two. The committer of
    a commit made through `createCommitOnBranch` is `web-flow`, which the policy asks for.
  - **The checks, in order:** the file list; every commit; the recipe's lock, byte for
    byte; the envelope (package set, majors, Checkov, overrides); the CHANGELOG. A lock the
    recipe did write is still refused outside the envelope: three cases build one with the
    recipe itself.
  - **An override is read by the package it names,** whatever it asks: a heal that moves a
    package under an override is the owner's to read.
  - **The recipe and all it reads come from the base.** A recipe, a `sitecustomize`, a uv
    configuration, requirements and overrides planted beside the pull request's two files
    change nothing and run nothing, and the test shows its trap does fire when run.

- [x] **R44.5** **Escalations** (D81m). Behaviours:
  1. `heal.py escalations` turns the plan and the observed Findings into issues to open, to
     comment on and to close, one per `heal: <reason>: <subject>`.
  2. The reasons are design.md's closed list, and a test reads that table.
  3. A cause that has gone is closed, with the run named.
  4. `no-fix`'s body describes the Suppression: its Fingerprint, what it accepts, and an
     expiry 30 days out. A test asserts that nothing writes `.security-scan.toml`.
  5. A Finding at `uv.lock` gives `dependabot-stalled` after half the window.
  6. A second run with the same cause comments, and never opens another issue.

  _Requirements: 11.1 to 11.6_

  **STATUS 2026-11-22:** ✅ 1 to 6, in `scripts/heal.py escalations`, 8 tests in
  `tests/test_heal_escalations.py`. It prints actions (`open`, `comment`, `close`) and
  applies none: R44.6's `escalate` job does.
  - **Changed from the task's wording: the same cause says nothing twice.** Behaviour 6
    had a second run comment. Requirement 11.1 asks for a comment *with any new evidence*,
    and a run every six hours would have written 28 identical comments in a week. Each
    issue carries a mark of the evidence it was told, and a run comments only when the
    evidence differs: another Finding, or another advisory.
  - **Added: only the Actions bot's issues count.** Read from #274 on 2026-11-22:
    `gh issue list --json author` names the bot `app/github-actions` with `is_bot`, and a
    comment's author `github-actions`. An issue of the same title that anyone else opened
    is neither commented on nor closed, and a mark in anyone else's comment is not read.
  - **Eight of the twelve reasons are this command's** to open and close: the plan's seven
    and `dependabot-stalled`. `policy-refused`, `checks-red`, `release-needs-owner` and
    `release-stopped` are opened by the steps that find them, and are left alone here.
  - **Requirement 11.6** (the heal's own failure is filed as any scheduled workflow's) is
    the workflow's, in R44.6.

- [ ] **R44.6** 👤 **The workflows** (D81j, D81k, D81n). Behaviours:
  1. `heal.yml`'s `observe`, `plan`, `propose` and `escalate` jobs, as design.md §4 lays them
     out. The release and tag jobs come in R45.4.
  2. `heal-auto-merge.yml`'s `judge` and `merge` jobs.
  3. **Shape tests:**
     - the triggers;
     - top-level `permissions: {}` and each job's grant;
     - the environments;
     - pinned actions;
     - no expression inside `run:`;
     - the App's login in the gate;
     - only `heal`-environment jobs name the App's secrets;
     - the jobs that resolve hold none.
  4. zizmor finds nothing in `.github/`, at the auditor persona too.
  5. A dispatch on the build branch with `dry_run=true` observes, plans and uploads its plan,
     and opens nothing. It needs only the workflow's token.

  _Requirements: 7.4, 8.3, 8.4, 8.5, 12.1 to 12.5_

  **STATUS 2026-11-22:** waiting for the owner's session, not attempted. The wave plan
  batches the 👤 tasks into one sitting in manual approve mode at the wave's end, so the
  executor passed over this one and went on with R44.7 and after. What the two workflows
  call exists and is tested:
  - `observe`: `heal.py mode --findings … --lock … --now …` prints `heal`, `checkov` or
    `none`;
  - `plan`: `heal.py plan` (or `plan --checkov`), then `heal.py apply --plan … --out …
    --run …`, which prints the commit's message; both in a job with no secret;
  - `propose`: `heal.py verify --plan … --dir …` on the artifact, as data; the commit made
    with apply's message; `signed_push.py <repo> heal/<date>-<hash>`; `heal.py body` for
    the pull request;
  - `escalate`: `heal.py escalations --plan … --observed … --issues … --now … --run …`
    prints actions for `.github/actions/file-issue`. `--issues` is `gh issue list --state
    open --json number,title,body,author,comments`;
  - `judge`: `heal_policy.py lock --base . --head <dir>`, with `files` from `gh pr view
    --json files` and `commits` from `repos/<repo>/pulls/<n>/commits` on stdin.

  Still to write with the workflows: finding an open heal pull request to rebuild
  (Requirement 7.5), and the shape tests of behaviour 3. R44.9's behaviours 5 and 6 come
  to the same sitting: the weekly run of `base_heal.py plan` and `apply`, and the pull
  request that carries the image gate's verdict on the old image and the new.

- [x] **R44.7** **Checkov's new versions, for the owner** (D81q). Behaviours:
  1. On a Monday's first run, a newer Checkov past the cooldown gives mode `checkov`.
  2. The plan edits `requirements-checkov.in` and re-locks with `--upgrade-package checkov`.
  3. The pull request is opened, and the policy leaves it for the owner because Checkov moved.
     No escalation issue is opened: the pull request is the notice.
  4. An open Checkov pull request is rebuilt, never duplicated.

  **STATUS 2026-11-22:** ✅ 1 to 4 as far as a script goes, in `scripts/heal.py` (`mode`,
  `plan --checkov`, and `apply`, `verify`, `body` for such a plan); 11 tests in
  `tests/test_heal_checkov.py`.
  - **Changed: any run of a Monday, not the first.** GitHub starts a scheduled run hours
    after its cron (the nightly, 8 hours late on five days of November), so *the first run
    of a Monday* cannot be told by the clock. `mode` says `checkov` on every Monday run
    while a newer Checkov is past the cooldown, and the same plan makes the same bytes,
    which a test holds, so a later run that day changes nothing.
  - **The plan lists every package that moves with Checkov,** and `apply` refuses a re-lock
    that moves anything else. The artifact is three files: the requirement with its pin
    moved, the lock, and the CHANGELOG with one item under `### Changed`.
  - **The policy leaves it for the owner** by its first check: `requirements-checkov.in` is
    not a file a heal changes. No issue is opened for it.
  - **Behaviour 4's other half is the workflow's:** finding the open pull request and
    rebuilding its branch is `propose`, in R44.6.

- [ ] **R44.8** **The live proof**. Behaviours:
  1. Once the App exists (§3) and R44 has landed: the first real heal, end to end. The App
     opens the pull request, the policy finds it eligible, the checks are green, and GitHub
     squashes it, signed. It is recorded with its run IDs.
  2. Until a real advisory arrives, a `dry_run` dispatch on `main` against `v1.5.3`'s tree
     plans the incident's three pins.

  Ticked with behaviour 1 recorded as waiting, as R28.2's behaviour 4 was, so that
  `build_status.py` does not send every resuming session back to it.

  _Requirements: 13.3_

- [x] **R44.9** **A base image whose tag has died is replaced** (D81u, amendment 3).
  Behaviours:
  1. **Measure first,** once the owner has allowed `hub.docker.com` (§3): each `FROM` base's
     `last_updated` today, and, from the `python` image's tag list, how often Docker's
     official images have retired an Alpine suffix, and how long the retired tag was still
     listed. The STATUS records both.
  2. `scripts/base_heal.py plan`, against the registry faked in the tests:
     - a tag unmoved for 30 days, with a newer Alpine suffix of the same Python minor that
       moved within 30 days, gives one move;
     - a tag that still moves gives none;
     - a newer Python minor is never proposed;
     - an index without `linux/amd64` and `linux/arm64` gives an escalation, never a move.
  3. `apply` rewrites every place the base is named, as 1.5.4's move did: the Dockerfile's
     two stages, `ci.yml`'s and `release.yml`'s licence diff, `check_image_licences.py` and
     `tests/test_licences.py`. Each is pinned by the index digest, with the tag beside it.
     Afterwards `git grep` finds the old tag only in history.
  4. **2026-10-24 replayed:** `python:3.12-alpine3.22`, last moved 2026-04-19, gives
     `python:3.12-alpine3.24`. Kept as a regression test.
  5. The pull request carries R43.4's verdict on the old image and the new.
  6. `heal.yml` runs it weekly, in `plan`'s grant, and `propose` opens the pull request. A
     pass takes R45's path, and a failure files one issue. With R44.6: 👤 if auto mode
     refuses.

  _Requirements: 17.1 to 17.6_

  **STATUS 2026-11-22:** ✅ 1 to 4, in `scripts/base_heal.py` (`plan`, `apply`), 10 tests in
  `tests/test_base_heal.py`. Ticked with 5 and 6 recorded as waiting: both are the
  workflow's, and go with R44.6 to the owner's sitting.
  - **Measured from Docker Hub on 2026-11-22.** `python:3.12-alpine3.24` last moved on
    2026-11-12 and `golang:1.27.4-alpine3.24` on 2026-11-16; both tags hold a newer digest
    than the Dockerfile pins, which is Dependabot's to take (#296 is the first). Of
    `python:3.12-alpine3.N`, eight are listed: 3.17 last moved 2023-12-01, 3.18 2024-04-10,
    3.19 2024-12-05, 3.20 2025-05-10, 3.21 2025-10-13, 3.22 2026-04-19, and 3.23 and 3.24
    both on 2026-11-12. So two suffixes move at once, one is retired every 131 to 239 days,
    and a retired tag is still listed almost three years on. 3.11 and 3.13 show the same.
    Being listed says nothing of a tag, and its date does.
  - **`plan`** treats every `FROM <image>:<version>-alpine<release>@<digest>` alike, the Go
    stages' too, and never changes the version. A replacement whose index lacks
    `linux/amd64` or `linux/arm64` is refused, exit 1, with no plan written. No reason of
    the closed list fits it, so the run fails and is filed as any scheduled failure is
    (Requirement 11.6), which is what Requirement 17.3 asks: no pull request, and the
    reason filed.
  - **`apply`** rewrites the five files 1.5.4's move rewrote, each tested on a copy of the
    real one, and writes them under `--out`.
  - **For the owner, at R44.6's sitting: Requirement 17.5 cannot hold as written.** A base
    move changes two workflows and the base's tag, which is outside the Dockerfile's
    envelope, so `heal_policy.py` never merges it and it is the owner's to land. Wave 3's
    R48.6 makes the licence check read the base from the Dockerfile, which leaves the move
    in one file. Whether a tag's move should then merge itself is a decision for that
    sitting. Nothing here assumes it.

- [x] **R44.10** **Two builds, one image, whatever the day** (D81ab, amendment 5). It needs
  no owner setting and may be built before R44.1.
  **Seam:** the Dockerfile as a file, read as `tests/test_dockerfile_pins.py` reads it; the
  built image, with `-m e2e`. Behaviours:
  1. **Record.** The Checkov and zizmor locks installed with `--only-binary :all:` on both
     architectures: which packages, if any, have no wheel. *Check:* the STATUS names the two
     runs.
  2. **Guard, existing.** `tests/test_reproducible_apk_log.py`, and CI's check *two builds of
     one tree are one image*.
  3. *With none lacking a wheel:* a test that the Dockerfile installs from wheels alone and
     names no build package is red. The build packages go, and it is green.
  4. *With some:* a test that each build package is named at an exact version is red. They
     are pinned, and it is green.
  5. **Record.** A rebuild of `v1.6.2`'s tree against the published digest, with each file
     that differs. *Check:* the STATUS names both digests.
  6. The README's sentence on reproducibility says what behaviour 5 measured, and no more.
     A test holds it to the words the STATUS allows.

  _Requirements: 22.1, 22.2, 22.3_

  **STATUS 2026-11-22:** ✅ 1 to 6, with one thing found that the list did not expect.
  - **Wheels, measured** in the pinned base on the dev machine, at `9af6abb`: all 97 lines of
    the Checkov lock and the one of zizmor's resolve to wheels whose hashes the locks hold,
    natively on arm64 and for `musllinux` on x86_64 by pip's platform tags. So behaviour 3
    applied and 4 did not: `gcc`, `musl-dev` and `libffi-dev` are gone, and the Checkov
    install takes `--only-binary=:all:` (`0e307be`). The build now calls apk once.
  - **The rebuild, measured** on the dev machine on 2026-11-22: `v1.6.2`'s tree (`f0e7150`),
    built cold in 367 s, against `ghcr.io/maverickhq/valvur:1.6.2` for arm64 (image
    `sha256:e378b785…`). Both hold 17,232 files, and the bytes of two differ:
    - `/var/cache/apk/APKINDEX.3cace40b.tar.gz`, which #301 took out of the image;
    - **`/etc/shadow`, not known before:** `adduser` writes the day it ran as the
      account's last password change, 20779 against the published 20778. CI's check builds
      its two images on one day, so it could not see it. Fixed in `83b4640`: the step that
      makes the account blanks the day, with a test on the Dockerfile and one on the image.
  - **Not measured: whether the layers are then equal.** The dev machine's own builder
    (Docker 25.0.18, BuildKit 0.12.6) does not rewrite timestamps, so its layers carry the
    build's clock and cannot be compared with a release's: 18,020 entries differed in
    modification time alone. A rebuild through a `docker-container` builder failed after
    77 s in the OSV-Scanner stage's module download, and was not tried again. The first
    release after this one is the first that can be rebuilt to its digest.
  - **The README** has no sentence on reproducibility, and neither have `SECURITY.md` nor
    the documents under `docs/` that a user reads. `tests/test_readme_reproducibility.py`
    holds the README to that until a release has been rebuilt to its digest.
  - **On the dev machine after each change:** the image builds, and the end-to-end suite
    passes (86, then 87 passed).

- [x] **R44.11** **Only the packages valvur loads** (D81ac, amendment 5). It needs no owner
  setting. **Seam:** the built image's own package list, read in an end-to-end test
  (`-m e2e`), against `.github/image-packages.txt`. Behaviours:
  1. **Record.** Each Alpine package in the image with what links or runs it, measured from
     the image on both architectures. *Check:* the STATUS lists them, and which nothing
     needs.
  2. **Guard.** The file names every package the image holds today, and the test holds the
     image to exactly that list. Seen red with one line removed.
  3. One slice for each package nothing needs: its line is removed, and the test is red. The
     Dockerfile removes the package, and it is green, with the end-to-end suite.
  4. **Record.** The Score on both lanes after the last removal, unchanged. If it moved,
     the removals are put back one at a time until it has not. *Check:* both runs in the
     STATUS.
  5. `SECURITY.md` says a removed package's bytes remain in the base's layer.

  **Changed by the pass:** the Score was to run after each removal. It runs once, after the
  last, and a change is found by putting removals back. The end-to-end suite still runs
  after each.

  _Requirements: 23.1, 23.2, 23.3_

  **STATUS 2026-11-22:** ✅ 1 to 5. The image holds 26 Alpine packages, from 38.
  - **Measured** on the dev machine (arm64), from the image's own files: 249 ELF files, each
    one's `DT_NEEDED` resolved to the package that owns the library. Named by an extension
    of CPython or by Opengrep's bundled modules, and kept: gdbm, libbz2, libcrypto3,
    libffi, libncursesw, libpanelw, libssl3, libuuid, readline, sqlite-libs, xz-libs, zlib,
    and musl. Named by nothing and kept, as data or as the shell: alpine-baselayout and its
    data, alpine-keys, alpine-release, busybox and busybox-binsh, ca-certificates and its
    bundle, ncurses-terminfo-base, ssl_client, tzdata, and apk-tools with libapk, which apk
    does not remove of itself.
  - **Removed, the chain under one unused module** (`434a0b0`): krb5-libs, krb5-conf,
    keyutils-libs, libcom_err, libverto, libtirpc, libtirpc-conf, libnsl and libintl. Only
    CPython's `nis` extension named libtirpc and libnsl, and only libtirpc named Kerberos.
    No Python file in the image imports `nis`: 5,605 read under Checkov and valvur, 1,097
    in the standard library. The extension goes with them, and `krb5-libs` leaves
    `ALPINE_RAISE`. The base's virtual package, `.python-rundeps`, is replaced by the names
    of the libraries that stay.
  - **Removed** (`0951b3d`): musl-utils, and scanelf with it. `ctypes.util.find_library`
    answers in the image as it does in the base: nothing, on musl.
  - **The list** is `.github/image-packages.txt`, and `tests/test_image_packages.py` holds
    the image to it (`5afba39`). It failed against the old image before each removal.
  - **After each removal,** on the dev machine: the image built and the end-to-end suite
    passed (88 passed). One run failed once for want of space in `/tmp`, which the suite
    fills by 4.6 GB a run: it is cleared before each run now.
  - **After the last,** at `0951b3d`: the Score is 74.1 with every track at its baseline on
    the dev machine (649 s) and on GitHub's Linux lane (eval run 45043469158), and the
    acceptance set passes on the dev machine. amd64's package list is held by the
    end-to-end job of R44's pull request.
  - `SECURITY.md` says where a removed package's bytes remain (`7857cc7`).

- [x] **R44.12** **The image's plan** (D81x, amendment 5).
  **Seam:** `scripts/image_heal.py`'s `main(["plan", …])`, over a verdict as `image_gate.py`
  writes it and a Dockerfile in `tmp_path`, with the registry, Alpine's index and Go's proxy
  faked in `tests/fake_registry.py`; the plan it writes. For the first behaviour,
  `image_gate.py`'s `main` over a canned Trivy report, as `tests/test_image_gate.py` drives
  it. Behaviours:
  1. The image gate's verdict names each entry's kind, from Trivy's own fields. The gate's
     existing tests pass unchanged.
  2. A blocking Alpine entry whose fixed version the index holds for both architectures
     plans one raise, at that version.
  3. When the index holds a later version, the raise is at the index's.
  4. When it holds an earlier one, or the fixed one for one architecture alone, the plan
     has no raise and names `no-alpine-fix`.
  5. A blocking Go module plans a raise in the `_RAISE` of the Scanner whose binary holds it.
  6. A fix in a new major version is `go-major`.
  7. A fix with no tagged version is `go-untagged`, and the plan holds no pseudo-version.
  8. A blocking entry in Go's standard library plans the newest patch of the pinned minor,
     by digest, for the one pin the four stages share.
  9. A base tag with a newer digest is planned first, and every raise the new base carries
     is dropped.
  10. An entry only a new Scanner release fixes is `scanner-version`, and plans nothing.
  11. An entry of a kind the plan does not know is named in the plan as unplanned, and is
      never dropped.
  12. Every item names its entry, its target and the rule that chose it. The same inputs
      give the same bytes.
  13. The plan asks nothing of a host other than the three faked. The socket guard holds it.

  **Added by the pass:** 11 and 13.

  _Requirements: 19.1, 19.2, 19.3, 19.4, 19.5, 19.6_

  **STATUS 2026-11-22:** ✅ 1 to 13, in `scripts/image_heal.py plan` and
  `scripts/image_gate.py`; 27 tests in `tests/test_image_heal_plan.py` and one in
  `tests/test_image_gate_kind.py`.
  - **The plan's parts:** `raises` (each with its `ARG`), `drops`, `base`, `go`,
    `escalations` and `unplanned`. Every item names the advisories it answers and the rule
    that chose it.
  - **Alpine's versions are ordered in Python,** since the plan runs in no container: held
    on eleven pairs that `apk version -t` calls `<`. A version it cannot read orders
    against nothing, and its package is `no-alpine-fix`.
  - **A Go module's fix** is the lowest fixed version in the major it is installed at, and
    must be one Go's proxy lists. A standard-library fix only in another minor is
    `go-major`, with the subject `go`.
  - **The new base's packages are read from the base itself,** `/lib/apk/db/installed` in a
    container with no network, through a runtime the tests stand in for. The index cannot
    say what a base carries. It is asked only when an Alpine package blocks: a base that
    moves with nothing blocking is Dependabot's, and R44.9's when the tag has died.
  - **Docker Hub's tag list** gives the Go and base digests, as R44.9 reads it. The plan
    asks three hosts and refuses any other, a next page's included.

- [x] **R44.13** **Apply, and the envelope** (D81x, amendment 5).
  **Seam:** `image_heal.py`'s `main` for `apply`, `envelope` and `escalations`;
  `heal_policy.py`'s `main(["image", …])` on a repository made in `tmp_path`. Behaviours:
  1. `apply` writes one Alpine raise into the Dockerfile and its trailer into the commit's
     message, and changes no other line.
  2. It writes a Go raise, the Go pin and the base digest the same way, one slice each.
  3. `envelope` calls two Dockerfiles the same when they differ only in envelope lines.
  4. It calls them different for a new stage, a new step, a changed URL and a changed
     checksum, one case each.
  5. `heal_policy.py image` accepts a pull request whose Dockerfile is the base's with the
     trailers' plan applied, byte for byte.
  6. It refuses one with a line the trailers do not account for, inside the envelope or
     outside it.
  7. A build that fails with a raise applied gives the escalation `scanner-source`, naming
     the Scanner whose stage failed, and no pull request.
  8. `heal.py verify` and the escalation table name the five new reasons. The test reads
     design.md's table.
  9. A test holds that the heal writes the Checkov lock, the CHANGELOG and the Dockerfile's
     envelope, and nothing else.

  **Added by the pass:** 7. `scanner-source` was in the design's table and in no task.

  _Requirements: 19.7, 19.8, 11.1_

  **STATUS 2026-11-22:** ✅ 1 to 9, in `scripts/image_heal.py` (`apply`, `envelope`,
  `failed`), `scripts/heal_policy.py image` and `scripts/heal.py escalations`; 25 tests in
  `tests/test_image_heal_apply.py`, 18 in `tests/test_heal_policy_image.py`, 4 in
  `tests/test_heal_writes.py`.
  - **The envelope is eleven lines of the real Dockerfile:** two bases' digests, four Go
    stages' patch and digest, five raise arguments. A base's tag, Go's minor and its image,
    a comment and an argument that runs on are outside it.
  - **Found by a test on the real Dockerfile:** its raise arguments are ordered by the
    package each entry names (`otel` before `otel/sdk`), not by the whole entry. `apply`
    sorted by the entry at first, which would have reordered three of the five. It sorts
    by name.
  - **The trailers are the plan,** so the policy re-applies them to the base's Dockerfile
    and asks for the same bytes. Added to design.md's four: `Heal-Drop: <ARG> <entry>`, for
    a raise that a new base carries.
  - **The policy does not judge the choice of a version,** which needs the network. It
    refuses a trailer that is not a heal's: a pseudo-version, a raise that lowers or
    repeats, an argument that is not a raise, more than one word in an entry, Go lowered or
    on another minor, another base, a drop of anything but an Alpine raise. Whether the
    result still blocks is the image gate's to say, as a required check (§3's row).
  - **`scanner-source`:** `image_heal.py failed --plan … --log …` reads the stage BuildKit
    names as failed, takes that Scanner's raises out of the plan and escalates it. A build
    that failed anywhere else is refused, exit 1, and explained by nothing.
  - **The five reasons** are in design.md's table, which now lists 17, and in `heal.py
    escalations`, which takes the image's plan with `--image-plan`. A Go module's subject
    is `<module> in <scanner>`: a title's parentheses would have been neutralised.
  - **Not decided here:** what the build does with an `ALPINE_RAISE` that a drop leaves
    empty. The pull request's own build answers it, and a red check keeps it from merging.

- [ ] **R44.14** 👤 **The image heal in the workflow** (D81x, D81y, amendment 5).
  **Seam:** `heal.yml` as a file, read as R44.6's shape tests read it; then a dispatched
  run. Behaviours:
  1. Shape: the schedule and dispatch are the only triggers, and no job that runs
     `docker build` holds a secret.
  2. Shape: `plan` runs the image plan beside the lock's, in the same grant, and `propose`
     opens one pull request for each plan.
  3. zizmor finds nothing, at the auditor persona too.
  4. The run's summary, written by a script the tests drive, gives the tree gate's verdict,
     the image gate's on both architectures, and the base tag's digest beside the pinned
     one. With nothing to change it says *nothing to heal*.
  5. **Proof.** A dispatch with `dry_run=true` on the build branch plans, uploads its plan
     and opens nothing.
  6. **Proof.** The next blocking entry in the image is healed by a pull request, or reaches
     the owner as an escalation. Ticked as waiting until it happens.

  _Requirements: 19.9, 20.1, 20.2, 20.3_

### Phase R45: security patches release themselves

- [x] **R45.1** **ADR-0032** (D81h, D81i). Behaviours:
  1. `docs/adr/0032-security-patches-promote-after-a-delay.md`, from design.md's text. It cites
     the requirement IDs it touches (N2.5, N4.3 and section N5's), because the traceability
     check fails an ADR that cites none.
  2. ADR-0020 gains a note that ADR-0032 amends it. `CLAUDE.md` §6 gains the row. The main
     `tasks.md` §5 notes the amendment of D64(e) and D62a for this class.
  3. §3 holds the owner's acceptance.

  _Requirements: 10.6_

  **STATUS 2026-11-22:** ✅ 1 to 3, and R45.6's behaviour 12 with it: the ADR carries the
  extension of 2026-11-21. It is written as *proposed*. The owner's standing authorisation
  of 2026-11-21 and the acceptance of D81aa at checkpoint B cover what it decides, and §3's
  row is where the owner marks it accepted or takes D81h's fallback. It cites N2.5 and
  N4.3: the main spec has no section N5, which this task's text named. `CLAUDE.md` holds
  its row, marked proposed, and is 200 lines.

- [x] **R45.2** **Release eligibility and the release policy** (D81g). Behaviours, each on a
  temporary repository:
  1. `heal_release.py check` accepts heal commits, Dependabot's squashed commits and
     patch-class commits since the tag. It refuses `feat`, `!`, and any other machinery
     change.
  2. `opening` renders the template from the plans.
  3. `prepare_release.py` takes `--date`, if it does not already, so the policy can
     reproduce it.
  4. `heal_policy.py release` accepts a release pull request that `prepare_release.py`,
     run on the base, reproduces. It refuses any other change, a version that is not patch
     plus one, and history that `check` refuses.
  5. `verify --tag` is `check` plus the patch-plus-one rule.

  _Requirements: 9.1, 9.2, 9.3, 9.4, 9.7_

  **STATUS 2026-11-22:** ✅ 1 to 5, in `scripts/heal_release.py` (`check`, `opening`,
  `verify`), `scripts/heal_policy.py release` and `scripts/prepare_release.py`; 23 tests in
  `tests/test_heal_release.py`, 9 in `tests/test_heal_policy_release.py`, 4 in
  `tests/test_prepare_release_opening.py`.
  - **One rule covers the three kinds of commit.** A heal commit is a `fix` and a Dependabot
    update squashed by its workflow is a `chore`, so `check` asks one thing of every
    commit: a patch-class type, no `!`, no `BREAKING CHANGE`. It also asks for at least one
    heal commit: a release with none is not the heal's.
  - **The opening is written from the commits' trailers,** not from plan files, which do
    not outlive the run that made them. The version a package moved from is read from the
    lock at the tag.
  - **`prepare_release.py` took `--date` already.** It gains `--opening` and `--trailer`,
    so the release commit can be reproduced whole. The policy calls its `planned()` on the
    base's checkout and compares file by file with the pull request's, as data.
  - **Measured on this repository:** `check --since v1.6.2` on R44's branch says
    `release-needs-owner`, for `feat(r44.2)`. So the release that carries R44's scripts and
    its three image changes is the owner's to cut, as it should be.

- [ ] **R45.3** 👤 **The signer chooses the brake** (D81h). Behaviours:
  1. `verify`'s tag step writes the principal as `signer`. It is tested on a temporary
     repository with two allowed signers, the owner and `valvur-heal`, signed for real with
     `ssh-keygen` keys made in `tmp_path`.
  2. A tag that the heal signed and that fails `heal_release.py verify` stops the release in
     `verify`, naming the check.
  3. `brake` is `release-security` only for a heal-signed tag that passed, and `release`
     otherwise. A rehearsal takes it from the `security_patch` input.
  4. `promote`'s environment is the expression. `notice` opens its issue only for
     `release-security`.
  5. `.github/allowed_signers` gains `valvur-heal`, with the public key the owner gives (§3).
  6. R16.3's release constraint tests are restated for the new job and its grant, and zizmor
     finds nothing.

  _Requirements: 10.1 to 10.5_

- [ ] **R45.4** 👤 **The heal's release and tag jobs**. Behaviours:
  1. Release mode: `release-plan` and `release-propose`, as design.md §4 describes them.
  2. Tag mode tags only a merged App release commit on `main` that has no tag yet. The key is
     written with mode 600 and deleted, and the tag is pushed with the App's token.
  3. A tag with no release gives `release-stopped`.
  4. Shape tests show that only `tag` reads `HEAL_TAG_KEY`. zizmor finds nothing.

  _Requirements: 9.4, 9.5, 9.6, 12.6_

- [ ] **R45.5** **The proof**. Behaviours:
  1. A rehearsal of R45's branch, dispatched with `security_patch=true`, selects
     `release-security`, opens the notice issue, and waits at the timer. It is cancelled
     there, as the main list's §4 step 6 cancels rehearsals at the brake. This needs the
     environment (§3).
  2. The first real security release, end to end, recorded with its run IDs. Ticked as
     waiting until it happens.

  _Requirements: 13.3_

- [x] **R45.6** **An image patch is eligible only when nothing a scan depends on moved**
  (D81aa, amendment 5).
  **Seam:** `heal_release.py`'s `main(["check", …])` on a repository made in `tmp_path`;
  `eval.compare`; `scripts/same_output.py`'s `main` with the container runtime faked, so
  that each of the two images gives canned output. Behaviours:
  1. **Guard, existing.** R45.2's tests: a lock-only patch is judged as before.
  2. `check` accepts a Dockerfile that differs from the tag's only inside the envelope.
  3. It refuses any other difference in the Dockerfile, naming the first line.
  4. `eval.compare` with `exact` fails when a track is above its baseline.
  5. It fails when one is below, by less than the ratchet's tolerance.
  6. `same_output.py` passes two images whose Scanners give one output on the golden
     recipes, once the run's identity is blanked.
  7. It fails when one Finding differs, naming the Scanner and the recipe.
  8. An image that cannot be pulled fails it. Nothing is assumed equal.
  9. A Scanner whose version moved since the tag makes the release `release-needs-owner`.
  10. So does an entry the image gate accepts that the latest release did not have.
  11. Each refusal names the condition that did not hold. A test reads the list of
      conditions from design.md, so that one added there without a refusal fails.
  12. **Record.** R45.1's ADR carries the extension of 2026-11-21, from design.md's text.
      *Check:* `scripts/check_traceability.py`.
  13. Once against two real images, with `-m e2e`: `valvur:dev` against itself passes.

  **Added by the pass:** 8, from design.md's error table, and 13.

  _Requirements: 21.1, 21.2, 21.3, 21.7_

  **STATUS 2026-11-22:** ✅ 1 to 13, in `scripts/heal_release.py check`, `scripts/eval.py
  --exact` and `scripts/same_output.py`; 5 more tests in `tests/test_heal_release.py`, 5 in
  `tests/test_eval_exact.py`, 7 in `tests/test_same_output.py`.
  - **`check` holds what the repository alone can say:** the Dockerfile inside its envelope,
    no Scanner's version moved (Checkov's in the lock included), and nothing newly accepted
    in `.github/image-accepted.yaml`. The Score and the two images' output need a built
    image, so the release run checks those two (R45.7).
  - **`--exact` also fails a track that was not measured.** *Every track equals its
    baseline* cannot be said of a track nobody ran.
  - **`same_output.py` reuses R47's own judgement:** `scanner_upgrade.capture` and
    `comparable`, for the six Scanners with a recipe. Gitleaks has none (R47.1) and is not
    compared. A Scanner that gives no output from both images fails it too: two empty
    reports are not evidence.
  - **Measured on the dev machine,** on the day's data: `valvur:dev` against itself gives
    one output from all six, in 60 s. So does `valvur:dev` at R44's head against the
    published `ghcr.io/maverickhq/valvur:1.6.2`, in 59 s: the image with no compiler and 26
    packages reports what 1.6.2 reports.
  - **The five conditions** of design.md's list are `heal_release.SCAN_CONDITIONS`, each
    with what checks it, and a test counts the two against each other.

- [ ] **R45.7** 👤 **`release.yml` checks it again** (D81aa, amendment 5).
  **Seam:** `release.yml` as a file, read as R16.3's release constraint tests read it.
  Behaviours:
  1. **The diff is shown to the owner first** (§0, item 4). Nothing below starts without it.
  2. The constraint tests are restated for the new steps, and are red.
  3. For a heal-signed tag, `verify` runs the envelope check and the exact Score.
  4. `artifact` runs `same_output.py` against the latest release's image.
  5. A failure of any stops the release before `promote`. The steps read nothing the heal
     wrote: a test holds that none takes an input from the heal's run.
  6. The next heal run escalates `release-stopped`, in `heal.py escalations`' tests.
  7. The notice issue lists each raise and the advisory it answers, read from the trailers.
  8. `docs/RELEASING.md` says no rehearsal is asked for this class, and why.
  9. zizmor finds nothing.

  _Requirements: 21.4, 21.5, 21.6_

### Phase R46: how fast it heals, and the documents

- [x] **R46.1** **Time to heal** (D81r). Behaviours:
  1. `scripts/heal_report.py --month YYYY-MM` reads the trailers of merged heal pull requests,
     and the releases, from GitHub's API, faked in the tests. For each advisory it prints
     publication, pull request, merge and promotion, against the 48-hour target.
  2. Each heal run's summary lists the open heals and the month so far.
  3. October 2026's incident is computed as the baseline: publication to the promotion of
     1.5.4.

  _Requirements: 13.1, 13.2_

  **STATUS 2026-11-22:** ✅ 1 and 3, in `scripts/heal_report.py`, 7 tests in
  `tests/test_heal_report.py`. Ticked with 2 recorded as waiting: the run's summary is a
  step of `heal.yml`, which R44.6 writes, and the report's Markdown is what it prints.
  - **What it reads:** the heal App's merged pull requests whose branch is `heal/…`, each
    one's merge commit for its `Heal-Advisory` trailers, and the releases. A heal is
    promoted by the first release published after it merged. One not yet released counts
    its hours up to now.
  - **An image heal's advisory has no publication time** in its trailer: the image gate's
    verdict carries none. Its hours are not computed, and the report says so, in place of
    a number it could not stand behind.
  - **The baseline, October 2026, by hand:** CVE-2026-111064 was published on
    2026-10-19T16:47:35Z (OSV) and 1.5.4 on 2026-10-25T09:17:06Z (GitHub): 136.5 hours,
    against a target of 48.
  - **R46.3's proof, with it:** `watchdog.yml` dispatched on this branch with
    `dry_run=true` (run 45054472236) read the repository's pull requests with its own
    token and filed nothing for 2026-W47, whose mark is #294, *chore: maintenance,
    2026-11-19*, the owner's, from this repository.

- [ ] **R46.2** **The documents**. Behaviours:
  1. `docs/RELEASING.md` gains *A security patch, released by the heal*: what it checks, the
     notice, how to cancel, and what `release-stopped` means.
  2. `docs/MAINTENANCE.md` says what heals itself, what reaches the owner (the escalation
     table), and what is left for the weekly routine.
  3. `SECURITY.md` states the window as a target, with D81e's residual risk, in a sentence
     the owner approves (§3).
  4. `CLAUDE.md` gets ADR-0032's row and its status and Next lines, and stays under 200 lines.
  5. The CHANGELOG's `[Unreleased]` is updated.

  The link check reads every new document.

- [x] **R46.3** **The weekly session, on the escalations and watched** (D81z, amendment 5).
  **Seam:** `docs/MAINTENANCE.md`'s prompt, read as `tests/test_maintenance_routine.py`
  reads it; `watchdog.watch`, with GitHub faked in `tests/fake_github.py` and `now` passed
  in, as its own tests drive it. Behaviours:
  1. The prompt reads the open `heal:` issues, opens one pull request for each it can
     resolve, and records its week on the issue *maintenance: the weekly record*. The
     paragraph is held to the prompt's *never* phrases.
  2. After Thursday 12:00 UTC, a week with neither a maintenance pull request nor a record
     gets the issue `watchdog: weekly maintenance, <week>`.
  3. A week with a maintenance pull request gets none.
  4. A week with a record of *nothing to fix* gets none.
  5. A week still in progress gets none.
  6. The issue is closed when either appears.
  7. A second run in the same state opens no second issue.
  8. A record written by anyone but the owner or the routine's account does not count. Nor
     does a pull request from a fork.
  9. **Guard.** `heal.yml` is on the watchdog's list. It is there once R44.6 writes it, since
     the watchdog reads every schedule. Seen red with the file left out.

  **Added by the pass:** 8. The repository is public, so anyone can comment on the record's
  issue or open a pull request from a branch named like the routine's, and either would
  have silenced the watchdog.

  _Requirements: 20.4, 24.1, 24.2, 24.3_

  **STATUS 2026-11-22:** ✅ 1 to 8, in `docs/MAINTENANCE.md`, `scripts/watchdog.py
  --maintenance` and `watchdog.yml`; 13 tests in `tests/test_watchdog_maintenance.py`, 4 in
  `tests/test_maintenance_record.py`. Ticked with 9 recorded as waiting: `heal.yml` does not
  exist until R44.6, and the watchdog reads every workflow that has a schedule, so the
  guard is written with the file.
  - **The week judged** is this one from Thursday 12:00 UTC, and the one before until then,
    so a week in progress is never judged and every run judges exactly one.
  - **Whose marks count:** a pull request titled `chore: maintenance, …` whose head is this
    repository and whose author is the owner, a member or a collaborator; or a comment
    naming the week, by one of those, on a record issue that one of those opened. The
    watchdog's own issue is opened once and said nothing more of, and any such issue is
    closed when its week gains a mark.
  - **The routine keeps its own copy of the prompt,** so the two new paragraphs reach it
    only when the owner updates the routine (§3). Until then a week in which it finds
    nothing to fix leaves no mark, and the watchdog will say so each Friday.
  - **`watchdog.yml`** gains the flag and no grant. Whether its token may list a public
    repository's pull requests with `pull-requests` unset is proved by a dry-run dispatch
    on this branch, recorded with R46's exit.

### Phase R47: Scanner upgrades that prepare themselves

- [x] **R47.1** **Measure first** (D81v, amendment 4). Behaviour: the STATUS records each of
  these:
  1. every place each Scanner's version is pinned today: the Dockerfile's stage,
     `scripts/scanner_pins.py`'s sources, the adapters, the golden fixtures, the documents.
     Say why #229 and #230 have been red since 2026-10-17, and #238 since 2026-10-24;
  2. for each Scanner, whether recapturing its fixtures twice, as `docs/MAINTENANCE.md`
     describes, gives the same bytes;
  3. for each Scanner's newest release, its Go toolchain, read from the binary's build
     information. A `go.mod` line is a minimum, not the toolchain.

  **STATUS 2026-10-25:** ✅ 1 to 3, in a cloud session (D61). **Pulled forward** into 1.6.0
  with R47.2 and R47.3, at the owner's word of 2026-10-25 (§3); R47.4 and R47.5 stay with R44
  to R46.
  1. **The pins.** Each Scanner's version is written in four kinds of place:
     - *its stage*, which Dependabot moves: the Dockerfile's `FROM` for Gitleaks, Trivy,
       OSV-Scanner and Syft; for Opengrep, `ARG OPENGREP_URL` with its two sha256 `ARG`s;
       `requirements-zizmor.txt`; `requirements-checkov.in` and the lock
       `scripts/lock-checkov.sh` writes from it. `scripts/scanner_pins.py` reads exactly these;
     - *its adapter*: `VERSION` in `src/valvur/adapters/<tool>.py`, which `run.json` records;
     - *its golden*: `tests/fixtures/golden/<tool>-<version>.json`, and the version in
       `PINNED_VERSIONS` in `tests/conftest.py`, which names it. Gitleaks has no golden:
       conftest builds its output;
     - *the documents*: `docs/PROTOCOL.md`'s Scanner table, and for Opengrep the default
       `VERSION` in `scripts/verify-opengrep.sh`.

     Not pins: test literals that build a `ScannerOutput` with a version, conftest's quiet
     fakes, comments that cite the version a behaviour was measured on, and records
     (`ROADMAP.md`, the CHANGELOG, `docs/history/`, `docs/acceptance/`).
     **Why #229, #230 and #238 are red:** each moves the stage alone (OSV-Scanner 2.7.0 and
     Syft 1.54.1 since 2026-10-17, Trivy 0.76.0 since 2026-10-24). Applying #238's one line to
     this tree fails exactly two tests, both in `test_scanner_pins.py`: the adapter still
     declares 0.75.0, and `PINNED_VERSIONS` and the golden's name still say 0.75.0. Nothing
     else fails (2,328 passed).
  2. **Twice, the same bytes?** `docs/MAINTENANCE.md` described no recapture, so the recipe
     is the one the goldens' commits used (`e521840`, `ef3c335`): the adapter's own command,
     as the `offline` Profile builds it, in one Scan Container fed a Snapshot of a fixture
     copy, its report kept as written. Opengrep, Checkov and OSV-Scanner on `broken-repo`;
     Trivy on its `package-lock.json` and `requirements.txt`; Syft on its `requirements.txt`;
     zizmor on `workflows-repo`. OSV-Scanner needs its offline databases first, and the
     networked adapter writes an empty report in a container with none. Two captures each,
     on today's image and data:
     - **byte for byte:** Opengrep (41,526 bytes), zizmor (7,999) and OSV-Scanner (1,411,614);
     - **only the run's identity differs:** Trivy's `ReportID` and `CreatedAt`, and Syft's
       `serialNumber` and `metadata.timestamp`;
     - **only the order differs:** Checkov's `failed_checks` (the same 13 checks), as
       `ef3c335` saw; and, found when 3.3.29 was recaptured, of its `passed_checks`, and of
       each check's `evaluated_keys`, which Checkov builds from a set, so in the order of the
       process's hash seed.

     So "the same" is judged after those fields are blanked and Checkov's checks sorted, and
     only those: anything else that differs refuses the recapture (R47.3).
  3. **Go toolchains,** by `go version` on each binary, copied from its image:

     | Scanner | pinned | its Go | newest | its Go |
     |---|---|---|---|---|
     | Gitleaks | 8.30.1 | go1.24.13 | 8.30.1 (2026-03-12) | go1.24.13 |
     | Trivy | 0.75.0 | go1.27.1 | 0.76.1 | go1.27.3 |
     | OSV-Scanner | 2.6.0 | go1.27.0 | 2.7.0 | go1.27.0 |
     | Syft | 1.54.0 | go1.26.8 | 1.55.0 | go1.26.8 |

     Opengrep is OCaml, zizmor Rust and Checkov Python: no Go. Gitleaks' go1.24 left Go's
     support when go1.26 was released, and its last release is 227 days old.

- [x] **R47.2** **Every pin moves with the Dockerfile's.** Behaviours:
  1. `scripts/scanner_upgrade.py`, given a Scanner and its old and new versions, updates
     every other pin R47.1 lists. It is tested on a copy of the tree with #238's change, and
     the tests that kept #238 red pass.
  2. A Scanner it does not know, or a change to more than one Scanner, is left for the owner,
     naming why.

  _Requirements: 18.1_

  **STATUS 2026-10-25:** ✅ 1 and 2, in `tests/test_scanner_upgrade.py`, on a copy of the
  committed tree. With #238's line applied, the script moves three pins (the adapter, conftest
  and the protocol table) and names `trivy-0.76.0.json` for R47.3; the two tests that kept
  #238 red then pass in the copy. "More than one Scanner" is read from the tree itself: the
  stages `scanner_pins.py` reads against the versions the adapters declare. A stage that does
  not pin the new version is left for the owner too. Exit 3 means left for the owner.

- [x] **R47.3** **The fixtures, recaptured, and the Score.** Behaviours:
  1. It recaptures the Scanner's fixtures twice and refuses a recapture that differs.
  2. It runs `scripts/eval.py --compare tests/eval/baseline.json` and writes each track's
     delta into the pull request's body.
  3. It writes the new binary's Go toolchain into the body.

  _Requirements: 18.2, 18.3, 18.4_

  **STATUS 2026-10-25:** ✅ 1 to 3, in `tests/test_scanner_recapture.py`, with the container
  runtime faked and `scripts/eval.py` stood in for by the `score.json` it writes. Against the
  image: zizmor's recapture is its committed golden byte for byte, and `go_toolchain` reads
  each binary R47.1 measured as `go version` does. `docs/MAINTENANCE.md` describes the recapture.

  **The session's summary, 2026-10-25** (slot C of 1.6.0, a cloud session, D61):
  - **#242 and #244** rebased twice, onto #246 (`6ca941d`), then, at slot M's request, onto
    #247 (`4fb6c07`). Both rebases resolved the CHANGELOG's `[Unreleased]` by keeping both
    sides. "Ready to land:" was posted on `5944641` and `a1e9c63`, with all eight required
    checks green; #244's image gate is red by design at 131 blocking.
  - **`build/1.6.0-the-image-current` (#248)**: R47.1 to R47.3, then six Scanners moved by
    `scripts/scanner_upgrade.py`, each to its newest release past the cooldown, each with
    every Score track unchanged: Trivy 0.76.0, OSV-Scanner 2.7.0, Syft 1.54.1, Opengrep
    1.31.0 (signed from `release-v1.31.0`, which `verify-opengrep.sh` now requires),
    zizmor 1.31.1 and Checkov 3.3.29. Gitleaks 8.30.1 is built from its Go module with
    go1.27.3. pip is gone from the image. The watchdog watches Opengrep's releases and each
    Scanner's liveness. Checkov's recapture found two orders R47.1 had not, its passed
    checks' and each check's `evaluated_keys`, and the judgement now sorts them.
  - **Measured here:** the Score 74.1, every track at its baseline. The acceptance set: 8 of
    8 pass. `verify.sh` passes. e2e: 74 passed, and 6 failed of D61 (i)'s cloud-only kind
    (a `full` scan's registries, and the database fetch inside a container). The image
    gate on amd64: 131 to 59 blocking, 5 with no fix, 0 accepted. The 59 are listed in
    #248's body for the owner's decision.
  - **Left for the owner:** the 59 entries for `.github/image-accepted.yaml` (or their
    upstream releases: Trivy 0.76.1 is past the cooldown on 2026-10-28, Syft 1.55.0 on
    10-26, Opengrep 1.32.0 and Checkov 3.3.30 on 10-29 and 10-27); Opengrep's new signer
    identity; the arm64 gate, read from #248's CI; and the tags, the landings and the
    release, as always.

- [ ] **R47.4** 👤 **It lands only when nothing moved** (D81v). Behaviours:
  1. `scanner-upgrade.yml`, as design.md §12 lays it out: on a Dependabot pull request that
     moves a Scanner's stage, and nothing else.
  2. `heal_policy.py scanner`: every track unchanged and every required check green gives 0;
     any track moved gives 1, and the pull request waits for the owner with the deltas.
  3. Shape tests: the triggers, `permissions: {}` and each job's grant, the environment,
     pinned actions, and package code only in `prepare`, which holds no secret. zizmor finds
     nothing.

  _Requirements: 18.5, 18.6_

  **Note 2026-11-01: re-plan R47.4 and R47.5 before building them (D81w).** R47.1's pins
  predate D81w. Trivy, OSV-Scanner and Syft are no longer `FROM` lines Dependabot moves: like
  Gitleaks, each is `ARG <SCANNER>_VERSION`, `_SUM` and `_RAISE`, read by
  `scripts/scanner_pins.SOURCES`, and the watchdog files `watchdog: <Scanner> <version>` for
  each release past the cooldown; Opengrep has always come that way. Of the Scanners,
  Dependabot still moves zizmor's lock alone (Checkov's has one writer, R42.3). It also moves
  the image's bases, and a bump of the one Go image the four stages share rebuilds every Go
  Scanner, so it is a Scanner upgrade too. So the trigger is the watchdog's issue, or that
  pull request; the preparation writes the three arguments and drops each raise the release
  already requires (the build refuses one); and R47.5's proof is the next such issue.

- [ ] **R47.5** **The proof.** Behaviour: the next Scanner pull request Dependabot opens is
  completed by the workflow, and lands or reaches the owner with its deltas, recorded with
  its run IDs. Ticked as waiting until it happens.

  _Requirements: 18.1 to 18.6_

---

## 3. The owner queue for this spec

R42.1 adds one row to the main list's §8 that points here. Nothing here blocks a test.

| item | ready after | what the owner does |
|---|---|---|
| approve this spec | done, in halves, 2026-10-24 | R42 and R43 approved, with amendments 1 and 2 (§0, item 7). R42.1 records the date, the half and D81's acceptance for it |
| decide R44 and R45's scope | **decided 2026-10-25** | the owner, 2026-10-25: the second half, R44 to R47, is approved as specced, and Checkov stays through 1.x, since replacing it would change the rule IDs of IaC Findings and so break Suppressions, which the 1.0 promise keeps matching through 1.x. R47.1 to R47.3 are pulled forward into 1.6.0; they grant no power to merge, tag or release. R47.4 and R47.5 stay with R44 to R46. Gitleaks is built from its source with a current Go. R43 (#244) lands before 1.6.0 is released. Start the rest of the second half with §0's prompt |
| land the lock fix, then release 1.5.4 | R42.2 | the fix landed as #235 on 2026-10-24, and Dependabot's alerts #5 to #12 closed with it. Release as `docs/RELEASING.md` says, with a rehearsal, since the lock is machinery. #234 closes after the `SELF_PIN` move or R43.2 |
| close #231 and #232 | done | Dependabot closed them itself on 2026-10-24 and opened #236 and #237, the same re-lock with auto-merge on; those were closed with `@dependabot close` the same day (R42.3's baseline). Another may come with Dependabot's next weekly run, until R42.3 lands |
| make the lock check required, optional | R42.4 landed | add `lock.yml`'s check to `main`'s required checks. The heal's policy runs the same comparison regardless |
| create the GitHub App `valvur-heal` | before R44.8 | Settings → Developer settings → GitHub Apps → New. No webhook. Repository permissions: Contents read and write, Pull requests read and write, Metadata read, nothing else. Install it on `MaverickHQ/valvur` only. Then create the environment `heal`, deployable from `main` alone, with the secrets `HEAL_APP_ID` and `HEAL_APP_KEY` |
| the heal's tag-signing key | before R45.3's behaviour 5 | `ssh-keygen -t ed25519 -C valvur-heal -f valvur-heal -N ''`. Put the private key in `heal` as `HEAL_TAG_KEY`, give the session the `.pub` line, and delete both local files |
| the environment `release-security` | before R45.5 | Settings → Environments → New: wait timer 720 minutes, no required reviewers, deployments from tags `v*` and branches `release/*` |
| PyPI's trusted publisher | before the first real security release | if valvur's publisher on pypi.org names the `release` environment, add a second publisher for `release-security` |
| the tag ruleset | R44.1 found it: *release tags*, active on `v*` | add the App as a bypass actor on that ruleset, for tags alone |
| accept ADR-0032 | **accepted 2026-11-24** | done: the owner accepted it with that day's decisions (`signal-and-adoption/tasks.md`, Phase R53). D81h's fallback is not taken |
| the owner-session tasks | when reached, if auto mode refused | R44.6, R45.3 and R45.4, in a session in manual approve mode, from each task's STATUS |
| the first live heal | R44 landed and the App created | nothing: the schedule runs it. Or dispatch `heal` on `main` with `dry_run=true` first |
| approve `SECURITY.md`'s sentence | R46.2 | read it in R46's pull request |
| accept the image's unfixed findings | R43.4's behaviour 1 | write each into `.github/image-accepted.yaml`, with an expiry, as `.security-scan.toml`'s Suppressions are written. ecdsa's CVE-2024-23342, accepted for the tree since 2026-09-14, is the first. Nothing automated writes the file |
| make the image check required, optional | R43.4 landed | add its two checks to `main`'s required checks |
| allow `hub.docker.com` for the build | **allowed 2026-10-25** | the owner, 2026-10-25: the build may read `hub.docker.com`. The product still names neither it nor any other new host |
| R47's workflow | when reached, if auto mode refused | R47.4, in a session in manual approve mode, from its STATUS |
| make the image gate required for pull requests | before R44.14's proof | add the image gate's two checks to `main`'s required checks, so a heal's image pull request cannot merge on a red gate (Requirement 19.9) |
| the weekly record's issue, and the routine's prompt | **ready** (R46.3, 2026-11-22) | open *maintenance: the weekly record* once; let the routine's connector comment on issues; paste `docs/MAINTENANCE.md`'s prompt into the routine, which keeps its own copy |
| amendment 5's owner-session tasks | when reached, if auto mode refused | R44.14 and R45.7, in a session in manual approve mode, from each task's STATUS |

---

## 4. What this does not change

- **`CLAUDE.md` §3, §4 and §10 hold.** No product feature writes to a Workspace or remediates
  one. The heal changes valvur's own repository, under a policy, as R28.2's auto-merge does.
  The product gains one field (R43.1).
- **No Suppression, override, scan configuration or image acceptance is ever written by
  automation.** Tests hold that (R44.5, R43.4).
- **Every release gate stays:** CI's verdict, the self-scan gate on the tree and the artifact
  (N2.5), the Score (N4.3), and the signature and attestations. Only who presses the brake
  changes, and only for one class of release (ADR-0032).
- **The owner's own releases keep the `release` environment and its reviewer.**
- **The constraint suite stays at 54 tests.** New tests go in new files.
