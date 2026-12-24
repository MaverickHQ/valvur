# Architecture decisions

Each locked decision, its reasons, and what was rejected. A decision is changed by a new
record that names the one it amends, never by rewriting one. [`CLAUDE.md`](../../CLAUDE.md),
section 6, gives each in one line.

| ADR | decision |
|---|---|
| [0001](0001-thin-host-shim-read-only-container.md) | Thin host shim with a read-only container engine |
| [0002](0002-layered-results-contract.md) | Layered results contract with one consumer per artifact |
| [0003](0003-per-class-finding-identity.md) | Fingerprints derive from each Finding Class's natural key |
| [0004](0004-opengrep-not-semgrep.md) | Opengrep replaces Semgrep for static analysis |
| [0005](0005-no-gpl-tools-in-the-image.md) | No GPL-licensed Scanners in the distributed image |
| [0006](0006-no-graph-database.md) | Findings are a table, not a graph |
| [0007](0007-internal-enrichment-no-external-platform.md) | Enrichment is internal, with no external prerequisites |
| [0008](0008-no-saas-coupled-dependencies.md) | No dependency may require an account, token or remote service |
| [0009](0009-human-in-the-loop-remediation.md) | The developer chooses which fixes to apply and when to rescan |
| [0010](0010-provable-non-exfiltration.md) | Non-exfiltration is a hard constraint, not a policy |
| [0011](0011-scan-output-never-enters-git.md) | Scan output never enters git history, on any branch |
| [0012](0012-vulnerability-db-lives-outside-the-image.md) | The vulnerability database lives outside the image |
| [0013](0013-checks-run-inside-the-container.md) | valvur's own Checks run inside the container |
| [0014](0014-no-html-report.md) | No `report.html` |
| [0015](0015-hand-rolled-mcp-stdio-transport.md) | The MCP server is hand-rolled over stdio, with no dependencies |
| [0016](0016-two-profiles-split-on-the-network-boundary.md) | Two Profiles, split on the network boundary |
| [0017](0017-selinux-relabelling-is-opt-in.md) | SELinux relabelling of the source tree is opt-in |
| [0018](0018-offline-package-name-index.md) | An exact index of package names, from primary sources, in the host cache |
| [0019](0019-one-image-checkov-included.md) | One image, with Checkov in it |
| [0020](0020-promote-after-validation.md) | Promote after validation: a candidate tag, re-tagged by digest |
| [0021](0021-the-file-set-is-the-git-view.md) | The File Set is the git view |
| [0022](0022-one-scan-container-fed-a-snapshot.md) | One Scan Container per Profile boundary, fed a Snapshot |
| [0023](0023-the-scanner-set-by-rule.md) | The Scanner set, decided by rule |
| [0024](0024-scan-returns-the-result.md) | `scan` returns the result |
| [0025](0025-fresh-data-without-a-terminal.md) | Fresh data without a terminal |
| [0026](0026-the-score.md) | The Score: detection measured, and held by a ratchet |
| [0027](0027-fresh-data-from-the-data.md) | Every dataset's age is its data's, and the fast-moving ones are fresh |
| [0028](0028-check-a-package-before-it-is-installed.md) | Check a package before it is installed, and know its registry |
| [0029](0029-static-analysis-rules-by-licence-and-measurement.md) | Static-analysis rules, by licence and by measurement |
| [0030](0030-reuse-what-cannot-have-changed.md) | Reuse a dependency Scanner's result when nothing it reads has changed |
| [0031](0031-one-skill-shipped-three-ways.md) | One skill that runs the workflow, shipped three ways |
| [0032](0032-security-patches-promote-after-a-delay.md) | Security patches promote after a delay the owner can cancel |
| [0033](0033-a-bar-on-maintained-code-for-every-rule.md) | A bar on maintained code decides which rules count toward the verdict |
| [0034](0034-the-gate-on-new-findings-scans-the-base.md) | The gate on new Findings scans the base ref itself |
| [0035](0035-a-projects-vex-is-honoured-as-a-suppression-is.md) | A project's own VEX statements are honoured as a Suppression is |
| [0036](0036-ranking-reads-what-the-project-declares.md) | Ranking reads what the project declares, and one dependency Finding lists its lockfiles |
| [0037](0037-standard-identifiers-mapped-in-one-file.md) | Standard identifiers are mapped in one file, and worded as mapped |
