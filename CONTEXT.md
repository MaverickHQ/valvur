# valvur

A fully offline security scanner for codebases, with particular attention to how
AI-generated code fails. It orchestrates third-party scanners, normalises their
output into a single model, ranks it by real-world exploitability, and writes it
where a developer or a coding agent can act on it.

## Language

### Scanning

**Scan Run**:
One complete invocation of valvur against one Workspace, producing one Results Folder.
_Avoid_: scan, job, execution, analysis

**Workspace**:
The developer's project being examined. No Scanner can modify it; valvur writes only the Results Folder into it.
_Avoid_: project, repo, target, source directory, codebase

**File Set**:
The exact files a Scan Run examines: the Workspace's git view, plus ignored agent configuration and `.env*` files, minus the project's excludes.
_Avoid_: scope, file list, working tree, tree

**Snapshot**:
A copy of the File Set, delivered to a Scan Container for one Scan Run and discarded after it.
_Avoid_: mount, checkout, archive, copy

**Scan Container**:
The one container in which the Scanners of one network boundary run during a Scan Run.
_Avoid_: fleet, worker, sandbox, runner

**Profile**:
The named breadth of a Scan Run — `offline` or `full` — determining which Scanners run and whether any network access is permitted. Split on the network boundary, not on speed (ADR-0016). The retired `quick`/`standard`/`deep` names still resolve.
_Avoid_: mode, level, preset, tier

**Scanner**:
A third-party tool that performs actual detection (Trivy, Gitleaks, Opengrep, zizmor, Checkov, OSV-Scanner, Syft). valvur never detects anything itself.
_Avoid_: tool, engine, plugin, analyser

**Check**:
A detection valvur performs itself rather than delegating to a Scanner — the Dependency Reality Check, AI Artifact scan, pinning hygiene, and Licence Hygiene.
_Avoid_: rule, test, custom scanner

**Name Index**:
The list of every package name on PyPI, npm, RubyGems, Packagist and crates.io, fetched by `valvur update` into the host cache beside the vulnerability database and mounted read-only into the container. What the Dependency Reality Check answers *existence* from, on every Profile, with no socket (ADR-0018). Exact, not probabilistic; plain text, one name per line. Built daily and published as a signed OCI artifact (the **Published Index**); built from the registries directly (the **walk**) by the workflow that publishes it, and by any machine that cannot reach it.
_Avoid_: package database, registry mirror, bloom filter, cache (that is the directory it lives in)

### Findings

**Finding**:
One problem identified in the Workspace, attributed to the Scanner or Check that produced it.
_Avoid_: issue, vulnerability, alert, violation, error, result

**Finding Class**:
The category a Finding belongs to — dependency vulnerability, secret, IaC misconfiguration, licence, dependency reality, or static analysis. Determines how its Fingerprint is derived.
_Avoid_: type, kind, category

**Fingerprint**:
A Finding's stable identity across Scan Runs, derived from its Finding Class's natural key. Never derived from line numbers. Byte-identical across machines.
_Avoid_: id, hash, key, signature

**Status**:
A Finding's relationship to the previous Scan Run — `new`, `persisting`, `fixed`, or `regressed`.
A previous Finding whose Scanner did not run this time has no Status: it is
**not re-checked**, carried until a Scan Run looks for it (29.0.5).
_Avoid_: state, disposition; "fixed" for a Finding nothing looked for

**Redaction**:
The replacement of a secret's value with its Fingerprint before any Finding is written to disk. Applies to every written artifact without exception.
_Avoid_: masking, scrubbing, sanitising

### Prioritisation

**Enrichment**:
Exploitability information attached to a Finding to rank it — distinct from the severity a Scanner assigns.
_Avoid_: metadata, context, intel, annotation

**Exploit Signal**:
Evidence that a vulnerability is exploited in reality rather than in theory: presence in CISA KEV, the KEV ransomware flag, and the FIRST EPSS probability.
_Avoid_: threat intel, exploit data

**Enrichment Provider**:
A source of Enrichment behind a common interface. The only Provider is local — a bundled KEV snapshot plus on-demand EPSS lookups.
_Avoid_: intel source, feed, backend

**Dependency Path**:
The chain from a direct dependency of the Workspace to a vulnerable transitive one, naming the direct package that must change.
_Avoid_: dependency chain, transitive path

**Slopsquat**:
A package registered by an attacker under a name that language models hallucinate. Detected by the Dependency Reality Check, not by any advisory database.
_Avoid_: typosquat, malicious package

### Output and disposition

**Results Folder**:
The `.security-scan/` directory written into the Workspace by the host, ignoring itself via its own `.gitignore`. Never committed.
_Avoid_: output directory, report directory, artifacts

**Provenance**:
The record of what a Scan Run actually did — Scanner versions, Enrichment age, what was skipped and why, what failed. Makes a clean result falsifiable.
_Avoid_: metadata, manifest, audit log

**Clean Scan**:
A Scan Run that completed with no Findings. Still writes a full Results Folder, so it is distinguishable from a Scan Run that never happened.
_Avoid_: pass, green, empty result

**Remediation Item**:
A proposed change addressing one or more Findings, ranked by Exploit Signal and independently applicable. A proposal for a human, never an instruction executed automatically.
_Avoid_: fix, recommendation, action, task

**Suppression**:
A recorded decision to accept a Finding, keyed by Fingerprint, carrying a mandatory expiry date. Lives in the Workspace and is committed — unlike the Results Folder.
_Avoid_: ignore, exception, waiver, mute, allowlist entry

**Inventory**:
Findings reported for review and never asserted: they are in `findings.json`, marked `inventory`, and count toward neither the verdict nor the gate. A rule's Findings are inventory when it lists sinks to review (D47a), or when it measures under the bar on maintained code, everywhere or in test material only (ADR-0033).
_Avoid_: hint, informational finding, low-confidence finding, hidden finding

**Coverage note**:
A statement of what a Scan Run could not inspect, written by valvur about itself. Not a Finding about the code, and never active. Some coverage notes make a nil result `inconclusive`.
_Avoid_: warning, gap finding, limitation finding

### Operating

**Machine setting**:
A value an operator sets for one machine, by a variable or in the user's `config.toml`: where the image, the cache and each mirror are. The project's committed `.security-scan.toml` holds none of them.
_Avoid_: option, config, environment (that is one of the two places it is set)

**Lane**:
One way valvur's own checks are run: on the developer's machine, on a remote Linux machine, in CI, in the release. A test that passes in one lane and fails in another has found a difference between lanes, not a fault in valvur.
_Avoid_: environment, pipeline (that is the workflows), stage (that is the release's)

### Measurement

**Score**:
The one number valvur's detection is judged by: the mean of its tracks, measured by `scripts/eval.py` and held by a committed baseline that no track may fall 2 points under (ADR-0026).
_Avoid_: benchmark, accuracy, grade

**Track**:
One part of the Score: a set of cases with known answers for one kind of problem, scored as true-positive rate minus false-positive rate. The eighth is scored differently: precision over hand-labelled Findings on the Corpus.
_Avoid_: suite, benchmark, category

**Corpus**:
The maintained open-source projects, pinned by commit, on which valvur's Findings are labelled true or false by hand. What it measures is whether a report on real code can be believed.
_Avoid_: test set, dataset, real-world sample

**Bar**:
The measured precision a rule must reach. ADR-0029's decides whether a rule ships. ADR-0033's, taken on the Corpus alone, decides whether its Findings are active or Inventory.
_Avoid_: threshold, quality gate, cutoff

**Heal**:
The repository's own upkeep, done without the owner: a mechanical change to valvur's pins that answers an advisory, proposed and merged under a policy that can rebuild it byte for byte. Never anything valvur does to a Workspace.
_Avoid_: auto-fix, remediation, self-repair, patching

