# Changelog

All notable changes to valvur are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). From `1.0.0` a minor
bump will keep the contracts that entry names; the `0.x` series allows a minor to
break things, and has.

## [Unreleased]

### Changed

- **Opengrep 2.2.0,** from 2.1.0. On valvur's fixture it reports the same 42 results on the
  same 11 files. Its binaries are signed as 2.1.0's were.
- **OSV-Scanner 2.8.1,** from 2.8.0, built from its release's source. On valvur's fixture
  it reports exactly what 2.8.0 reported. It still requires `golang.org/x/net` 0.64.0
  itself, so nothing is raised in it.
- **The image's Trivy and Gitleaks link fixed modules.** The published image's gate blocked
  on 8 advisories on 2026-12-30: three in Trivy 0.77.0's OpenTelemetry OTLP exporters,
  fixed in 1.48.0, and one in Gitleaks 8.30.1's `andybalholm/brotli`, fixed in 1.2.7. No
  release of either links the fix yet, so each module is raised to it. Alpine's
  `sqlite-libs` raise moves to 3.54.1-r2, the version Alpine now holds, since the image no
  longer built with 3.54.1-r1.
- Internal: a workflow step that pipes a command into `tee` fails when the command does.
  The weekly corpus run had reported *CORPUS FAILED* under a green step.
- **OSV-Scanner 2.8.0,** from 2.7.1, built from its release's source. It requires
  OpenTelemetry 1.47.0 and `golang.org/x/net` 0.64.0 itself, so nothing is raised in it any
  more. On valvur's fixture it reports every advisory 2.7.1 reported.
- **Syft 1.58.0,** from 1.57.2, built from its release's source. On valvur's fixture its SBOM
  names the same 4 components. `golang.org/x/net` stays raised to 0.64.0: 1.58.0 asks for
  0.63.0.
- Internal: CI repeats less, and checks what it checked. On 2026-12-26 a pull request's run
  took 20 minutes and the run on `main` after it 19. A run now reuses the image a run on
  `main` built when nothing the build reads has changed, and still builds it again from
  nothing, on both architectures, to compare the two. The end-to-end suites run as four
  parts side by side on each architecture, under the one required check, which is red if
  any part failed or did not run. A push to a pull request cancels the run of the commit
  before it; a run on `main` is never cancelled. A push to `main` does not test again a
  tree its pull request's run passed within the day, though it scans itself again on the
  day's data. Dependabot opens its updates at 02:00 UTC.

## [1.8.0] — 2026-12-25

A security correction, with a release that changes little else. In three places valvur
wrote a secret or a finding into a file it says holds none: `raw/`, a Finding's evidence,
and the tarball `valvur doctor --bundle` makes. Each is a file on the machine that ran
the scan, nothing was sent anywhere, and all three are corrected under *Security*. No
Fingerprint moves, so every Suppression stands.

Beside them nothing a scan reports changes: valvur's output differs from 1.7.0's in the
six places under *Added*, *Changed* and *Fixed*, and no other. Before the corrections
were added, this tree and the published 1.7.0 reported the same Fingerprints on the
acceptance set's eight Workspaces, and six Scanners gave one output from both images
(2026-12-25, on Linux arm64). `docs/PROTOCOL.md`, the contract tests and the Score's
baseline are untouched since 1.7.0. From this release the image's four SBOMs are
attested, and a VEX document states what the image does not fix.

### Security

Three places where valvur wrote what it says it does not. Each is a file on the machine
that ran the scan, and nothing was sent anywhere. All three date from before `1.0.0`.

- **A secret whose value JSON escapes stayed in `raw/`.** `raw/` holds each Scanner's own
  JSON, and a value with a newline, a quote or a backslash, a private key among them, was
  searched for as Gitleaks reports it and never found as it was written. It was in clear in
  `raw/gitleaks.json`. Each string is now read as JSON reads it before it is searched.
- **A secret in a line another Scanner quoted stayed in that Finding's evidence.** When a
  static-analysis rule matched a line Gitleaks had found a secret in, `findings.json` held
  the line whole. Every Finding's evidence now loses each value Gitleaks reported. No
  Fingerprint moves.
- **`valvur doctor --bundle` named findings after a rescan.** Its copy of `run.json` said
  which finding went and which came, by rule and path, though `SUPPORT.md` says the tarball
  never holds your findings. The copy now says how many. **If you attached such a tarball
  to a public issue after a rescan, read it again.**

A Results Folder written by an earlier version keeps what that version wrote: scan again,
or delete `.security-scan/`.

### Added

- **`valvur doctor --settings`** prints the report, then each of the 16 machine settings
  with the value in use and where it came from. Its `--help` gains the flag.
- **What each fetch checked.** Every record under `network.fetched` in `run.json` gains
  `checked`, the checks that fetch made, from `signature`, `digests`, `count`, `order`,
  `format`, `tls`, `puller` and `runtime`. The four fields 1.7.0 writes are unchanged.
  [`docs/AIR-GAPPED.md`](docs/AIR-GAPPED.md) gives the words by dataset and source.
- **OSV's databases in the cache's listing.** The listing `valvur update --prune` and
  `valvur update --clear` print has a row for them: their size, the oldest ecosystem's
  age and how many are held. The total counts them, and so does `valvur doctor`'s cache
  line. `valvur cache`, the old name, prints the same listing.

### Changed

- **`valvur update --clear` removes OSV's databases** with the rest, and so does the old
  name, `valvur cache --clear`.
- **The guides.** `docs/CLI.md` has a table of all 16 settings, generated from the one
  table the code reads. `docs/AIR-GAPPED.md` said a static mirror "is verified by the
  digests of what it serves"; no digest is compared, and it now names the checks that
  are made.

### Fixed

- **`valvur update` and a refused signature on the malicious list.** When that list
  alone was due, the refusal ended the command in a traceback. It is now reported, with
  the way round, and the update ends not ok.

### The release's evidence

Not a change to valvur's output: what a release publishes beside the image, from the
next promotion on.

- **The four SBOMs are attested.** The release attests the CycloneDX and SPDX SBOMs of
  each architecture with cosign, on the image's digest, and checks each attestation
  against the file it attaches before anything is published.
- **A VEX document, when there is something to state.** When the image holds a
  vulnerability with no fix yet, or one the owner accepted, the release writes an
  OpenVEX document about the image's digest, attests it and attaches it. A rehearsal
  shows the SBOMs' attestations and the document; the document's own attestation is
  made first at a promotion.

## [1.7.0] — 2026-12-24

A feature release, and the image's security fixes with it. valvur gates a pull request on
what it adds (`gate --new-since`), honours a project's own VEX, ranks by what the project
declares, and names the CWE and OWASP categories each finding is mapped to. Rules under the
bar on maintained code are listed for review and no longer active, so the Score is
re-based: 76.8, from 74.1, every track at its baseline (run 51564151479).

On 2026-12-24 the scan of the published 1.6.3 image blocked on 24 findings with a fixed
version (run 51547157779): 15 in BusyBox, 8 in `krb5-libs` and 1 in SQLite, all from the
base. This image holds no Kerberos, and its gate blocks on none and accepts nothing, the
same on both architectures (run 51564151238). Six findings have no fixed version to move
to, the same six as in the published image: CVE-2024-23342 in `ecdsa`,
GHSA-8r27-mm5g-38ww in `blakesmith/ar`, which Syft links, and four in `orjson` 3.12.0,
which Checkov needs through `policy-sentry`. valvur's scan of itself is clean, with those
four accepted until 2027-01-10 in `osv-scanner.toml`, where they come back on that day.
Opengrep moves to 2.1.0, Checkov to 3.4.14 and Syft to 1.57.2. Every contract stands:
protocol 2, `fp_version` 1, `findings.json`'s schema 1 and the reply's schema 2.

### Added

- **A gate on what a pull request adds.** `valvur gate --new-since REF` fails only on
  findings REF does not already have. valvur scans REF's tree itself, read with git's
  plumbing and never checked out, keeps that result in its cache and compares by
  fingerprint: there is no baseline file to commit. An incomplete scan and a lapsed
  suppression still fail, and two scans that did not use the same image, Profile and data
  are not compared. `valvur scan --ref REF --out DIR` is the scan it runs.
  [`docs/CI.md`](docs/CI.md) has the pipeline and the two limits.
- **A project's own VEX.** `.security-scan.toml` may name an OpenVEX document and a date it
  is accepted until, as `[[vex]]`. A statement that a dependency is not affected, with its
  reason, or has the fix, suppresses that finding, which says so with the document's
  author and time. valvur reads no document that is not named, and writes none.
- **Ranking reads a declaration.** `[[context]]` says a path is internet-facing or holds
  sensitive data, and a finding under it ranks ahead of the others in its own tier. It is
  the project's statement, and `REMEDIATION.md` calls it a declaration: valvur does not
  work out what is reachable.
- **A dependency finding names every lockfile it was found through,** as `paths`, in
  `findings.json`, in SARIF and in the `findings` reply. It named the first and dropped
  the others, so fixing the one named left the finding in place.
- **Every finding names the CWE and the OWASP categories its rule is mapped to,** as `cwe`
  and `owasp`: in `findings.json`, in SARIF as taxonomies, relationships and tags, and in
  the `findings` reply. The lists are the OWASP Top 10:2025, the Top 10 for LLM
  Applications 2025 and the Top 10 for Agentic Applications 2026, each read from OWASP's
  own pages on 2026-11-23. A dependency finding takes the CWE its advisory gives.
  `valvur findings --owasp A05:2025` lists a category's, and `SUMMARY.md` counts by
  category once there is more than one. A mapping says where a finding sorts in a
  taxonomy other tools use. It is not a statement of what valvur detects.
  [`docs/OWASP-MAPPING.md`](docs/OWASP-MAPPING.md) lists every rule beside its
  identifiers, and each list's categories that none is mapped to.
- **Guides for DefectDojo and Dependency-Track,** each showing your own pipeline's step
  with your own token and what arrives, measured against the tool itself:
  [`docs/DEFECTDOJO.md`](docs/DEFECTDOJO.md) and
  [`docs/DEPENDENCY-TRACK.md`](docs/DEPENDENCY-TRACK.md). valvur uploads nothing.

### Changed

- **The README opens on valvur's own output.** Its header is four screens of the CLI,
  recorded by `scripts/media/capture.py` on the acceptance set and set by
  `scripts/media/compose.py`: a check before an install, the findings ranked first in a
  project an agent wrote, the gate failing on a malicious package, and what a scan sent
  anywhere. The logo is now two chevrons, a guard's stripes and the two v's of the name;
  the shield and the earlier demo are gone. The Claude Code plugin carries it as its
  icon, and the MCP Registry's entry names it from this release.
- **The OpenSSF Best Practices badge, passing.** The README shows it beside Scorecard's,
  and [`docs/BEST-PRACTICES.md`](docs/BEST-PRACTICES.md) holds the answer to each
  criterion with its evidence, as the form was given them on 2026-12-12.
- **The Score is 76.8, re-based from 74.1.** With rules under the bar listed for review
  and no longer active, three tracks measure a different set and are recorded at what
  both lanes measured: Python 39.1 from 40.9, JavaScript 54.2 from 55.0, and precision on
  maintained code 29.4 from 2.3, where 4 of 16 active findings are real and 147 more are
  listed for review. The other six tracks did not move.
- **Opengrep 2.1.0, from 1.31.0, and an image 139 MB smaller.** Since 2.0.0 Opengrep is a
  native binary that unpacks nothing, so the image no longer carries 239 MB of it unpacked.
  The upgrade was accepted on the judged Findings and not on the Score, which had risen for
  the wrong reason: 2.x reads `.semgrepignore` from the scanned root and never reads a file
  named `*.min.js`, so it read less. valvur now turns both off, and on the 48 maintained
  projects every rule reports what it reported before. Two things do change. A rule that
  names `*.json` now applies to a file whose name starts with a dot, so a mutable git ref
  in `.mcp.json` is reported by `valvur.pinning.mutable-git-ref` too. And taint is followed
  into the code after a `try`: on the OWASP Benchmark for Python 14 more cases are
  reported, 5 of them vulnerable and 9 safe, and none fewer.
- **Checkov 3.4.14, from 3.3.29, and Syft 1.57.2, from 1.57.1.** On valvur's fixtures both
  report what they reported: Checkov the same checks on the same resources, Syft the same
  components. The infrastructure track is where it was.
- **SARIF: an ignore valvur did not accept is no longer written as a suppression.** A
  project's own ignore with no reason and no expiry (a `.trivyignore` entry, a `nosemgrep`
  comment) leaves the finding live, and valvur wrote it as a SARIF suppression with
  `status: rejected`, which the standard defines as not suppressed. Measured, DefectDojo
  reads any suppression as accepted and filed that live finding as an inactive false
  positive. The ignore is now in the result's `properties.ignoredBy`, and a `suppressions`
  entry always means an accepted risk. `findings.json` is unchanged.

### Fixed

- **The image no longer records the day it was built.** `adduser` writes the day it ran
  into `/etc/shadow`, as the account's last password change. Rebuilt a day after its
  release, `v1.6.2`'s tree differed from the published image in two of 17,232 files: this
  one and Alpine's index above. CI builds its two images on one day, so its check could not
  see it. The step that makes the account now blanks the day.

### Changed

- **`docs/RULES.md` lists every rule that fired on real code, not valvur's own alone.**
  Gitleaks', Checkov's and zizmor's rules each have a row with two measurements that are
  never added together: on the 48 maintained projects of the corpus, labelled by hand, and
  on the Score's planted cases. Checkov's and zizmor's 776 Findings there were judged for
  the first time, 241 of them by D82b's sample: 153 true and 88 false. A rule with fewer
  than five judged Findings on maintained code now reads *unmeasured there*. Nothing valvur
  reports has changed: this is the measurement the next release's bar is set from.
- **The image is built with no compiler.** The step that installs Checkov added `gcc`,
  `musl-dev` and `libffi-dev` at whatever version Alpine held that day. Every package of
  the Checkov and zizmor locks has a wheel for both architectures, so the three are gone,
  and a later package with no wheel now fails the build instead of compiling in silence.

### Security

- **SQLite 3.54.1-r1 and BusyBox 1.37.0-r35 in the image.** Alpine keeps one version of a
  package, and by 2026-12-16 it had replaced the 3.54.1-r0 and 1.37.0-r32 that
  `ALPINE_RAISE` pinned, so the image stopped building at `apk add` (run 49824276435). By
  2026-12-23 it had replaced BusyBox 1.37.0-r34 too (run 51313594593), whose gate blocked on
  five more advisories in BusyBox, fixed in 1.37.0-r33 to -r35, and one in SQLite, fixed in
  3.54.1-r1. The raises of sqlite-libs, busybox, busybox-binsh and ssl_client move to what
  the repository holds.
- **The image holds 26 Alpine packages, from 38, and no Kerberos.** On 2026-11-19 the image
  gate blocked on 21 advisories in `krb5-libs` (run 44475786283), which the image held for
  one reason: CPython's `nis` module links `libtirpc`, and `libtirpc` links Kerberos. Nothing in the image imports
  `nis`. The module is gone, with `krb5-libs`, `krb5-conf`, `keyutils-libs`, `libcom_err`,
  `libverto`, `libtirpc`, `libtirpc-conf`, `libnsl` and `libintl`, and with `musl-utils` and
  `scanelf`, which nothing runs. `.github/image-packages.txt` names what stays, and a test
  holds the image to it. The Score is unchanged at 74.1 (eval run 45043469158). A removed
  package's bytes remain in the base image's layer: `SECURITY.md` says what that means.

## [1.6.3] — 2026-12-11

A security release for the image. On 2026-12-10 the nightly scan of the published 1.6.2
image blocked on 57 findings with a fixed version (run 48621276710): 24 in Go's standard
library and 6 in `golang.org/x/net`, in the Go Scanners, and 14 in OpenSSL, 10 in SQLite and
3 in BusyBox, from the base. This image's gate blocks on none of them and accepts nothing,
the same on both architectures (run 48731127311). Two findings have no fixed version to move
to, as in the published image: CVE-2024-23342 in `ecdsa`, and GHSA-8r27-mm5g-38ww in
`blakesmith/ar`, which Syft links. valvur's scan of itself reports four more, in `orjson`
3.12.0, which Checkov needs through `policy-sentry`: published on 2026-12-08 and 2026-12-10,
none has a fixed release, and each is accepted until 2027-01-10 in `osv-scanner.toml`, where
it comes back on that day. Trivy moves to 0.77.0 and zizmor to 1.33.1, and the four Go
Scanners are built with Go 1.27.5. The Score is 74.1, every track at its baseline. Every
contract stands: protocol 2, `fp_version` 1, `findings.json`'s schema 1 and the reply's
schema 2.

### Changed

- **Trivy 0.77.0,** from 0.76.2. It requires OpenTelemetry 1.47.0 and `golang.org/x/crypto`
  v0.59.0, so its OpenTelemetry raises go; `golang.org/x/net` stays raised to v0.64.0. Its
  report on the fixture lists the same 75 findings as 0.76.2's.
- **zizmor 1.33.1,** from 1.32.0. Its report on the fixture is byte-identical to 1.32.0's.

### Security

- **OpenSSL 3.5.10-r0 and BusyBox 1.37.0-r32 in the image,** raised past the base by
  `ALPINE_RAISE`. On 2026-12-01 Alpine replaced OpenSSL 3.5.9-r1, the raised version, and the
  image stopped building (run 47024555316). The published image's gate blocked on 17 in that
  run: in libcrypto3 and libssl3 each, CVE-2026-84785, -84786, -107493, -107494, -120666,
  -121482 and -124709; in busybox, busybox-binsh and ssl_client, CVE-2026-140044.
- **Go 1.27.5 for the four Go Scanners, and `golang.org/x/net` v0.64.0 in Trivy, OSV-Scanner
  and Syft.** On 2026-12-09 the published image's gate blocked on CVE-2026-97044, -97047,
  -97048, -97049, -97050 and -97053 in the Go standard library each Go Scanner links (1.27.4,
  fixed in 1.27.5), and on CVE-2026-97044 and -97047 in `golang.org/x/net` v0.62.0 (fixed in
  0.64.0) in the three that link it (run 48359845206). `x/net` v0.64.0 requires
  `golang.org/x/crypto` v0.60.0, past the commit GO-2026-5932's raise pinned, so that raise
  goes from the three.
- **`klauspost/compress` v1.20.2 in Gitleaks,** from the v1.20.1 `GITLEAKS_RAISE` already
  raised it to. On 2026-12-11 the gate blocked on CVE-2026-116591 (GHSA-fpmh-frq8-7rj8, a
  panic in zstd on a two-block frame), fixed in 1.20.2 (run 48702286589).
- **SQLite 3.54.1-r0 in the image,** raised past the base by `ALPINE_RAISE`. The gate blocked
  on ten in sqlite-libs 3.53.4-r0 on 2026-12-10: CVE-2026-119371 to -119379 and
  CVE-2026-119591. Alpine 3.24's repository holds 3.54.1-r0; no digest of the base's tag does.

### Fixed

- **Alpine's repository index is no longer kept in the image.** apk-tools 3 writes it to
  `/var/cache/apk` even under `--no-cache`, so every image built on Alpine 3.24 carried
  3 MB of it, dated the minute it was built. Alpine republishes an index whenever any package
  moves, so two builds of one tree gave one image only while it published nothing between
  them: on 2026-11-21 it published between the two builds of `main` and they differed (run
  44916424890). Each step that calls apk now empties that cache in the same layer.

## [1.6.2] — 2026-11-21

A security release for the image. On 2026-11-21 the nightly scan of the published 1.6.1
image blocked on 51 findings with a fixed version (run 44900400992), in Go's standard
library, four Go modules the Scanners link, Checkov's soupsieve, and krb5-libs, zlib and
OpenSSL from the base. This image's gate blocks on none of them and accepts nothing, the
same on both architectures (run 44894768505). One finding has no fixed version to move to:
CVE-2024-23342 in `ecdsa`, as in 1.6.1. krb5-libs, zlib and OpenSSL are raised past the
base, a route the image had not needed before, because no `python:3.12-alpine3.24` image
carries their fixes yet. Syft moves to 1.57.1, Trivy to 0.76.2, OSV-Scanner to 2.7.1 and zizmor to
1.32.0. The Score is 74.1, every track at its baseline. Every contract stands: protocol 2,
`fp_version` 1, `findings.json`'s schema 1 and the reply's schema 2.

### Security

- **The image's Go Scanners on Go 1.27.4,** for CVE-2026-97054 in the standard library, and
  with `golang.org/x/crypto` raised to GO-2026-5932's fixed version
  (`v0.58.1-0.20261009181718-2f1f834330b2`), which no release of Gitleaks, Trivy,
  OSV-Scanner or Syft past the cooldown requires yet. Both held the nightly scan of the
  published 1.6.1 image red (#273).
- **The Python base at its current digest:** Alpine 3.24.4, Python 3.12.16. It still ships
  krb5-libs 1.22.2-r1 and zlib 1.3.2-r1, whose fixes are in Alpine's repository but in no
  base image yet.
- **krb5-libs 1.22.3-r0, zlib 1.4-r0 and OpenSSL 3.5.9-r1 in the image,** raised past the
  base by the Dockerfile's `ALPINE_RAISE`, each at its exact fixed version. They were the
  last 32 the image gate blocked on, the same on both architectures: in krb5-libs,
  CVE-2026-40355, -40356, -71199, -71200, -107364, -107708, -107778, -107884, -111423,
  -112314 to -112323, -118380 and -119079; in zlib, CVE-2026-4738; and in OpenSSL's
  libcrypto3 and libssl3 each, CVE-2026-88822, -88823, -95691, -95692 and -107496, fixed in
  Alpine's repository on 2026-11-19. The build refuses a raise the base already carries, so
  the raise is dropped when a base image takes the fix.
- **OpenTelemetry raised to 1.47.0 in Trivy, OSV-Scanner and Syft,** for CVE-2026-128085,
  which no release of theirs past the cooldown links yet.
- **containerd 2.4.2 in Trivy and Syft,** from 2.4.1, for CVE-2026-95839. Trivy 0.76.2 and
  Syft 1.57.1 require it themselves, so nothing raises it.
- **soupsieve 4.0.1 in Checkov's lock,** from 2.9.2, for CVE-2026-126190 to -126193. It held
  the self-scan gate red on every pull request from 2026-11-14.

### Changed

- **Syft 1.57.1,** from 1.55.0, built from its release's source. Its SBOM names a scanned
  file by its path in the project (`/requirements.txt`), as its packages' locations already did.
- **Trivy 0.76.2,** from 0.76.1, and **OSV-Scanner 2.7.1,** from 2.7.0, built from their
  releases' source.
- **zizmor 1.32.0,** from 1.31.1. Its report on the fixture is byte-identical to 1.31.1's.
- **uv 0.13.7,** from 0.13.5, in `[tool.uv] required-version`: Dependabot's uv updater
  refused the project's pin (`tool_version_not_supported`, run 42361522345), so no uv update
  reached a pull request. Under 0.13.7 the Checkov recipe rewrites its lock byte for byte and
  `uv lock --check` passes. The Mac needs `uv self update 0.13.7`.

### Fixed

- **A reused result names the image that made it** (ADR-0030, amended). Since 1.6.1 one
  Scanner version is built two ways, upstream's binary and one with its modules raised, so
  the version alone no longer says what answered: 1.6.1's image could reuse a result 1.6.0's
  had stored. The key now holds the digest of the image's inputs. The cost is
  one fresh run of Trivy and OSV-Scanner after each upgrade of valvur.

## [1.6.1] — 2026-10-31

A security release for the image. Its four Go Scanners are built from their releases' own
source, each with the modules it links raised to the fixed version of an advisory the image
gate names (D81w). That clears the eight advisories that have held the nightly scan of the
published 1.6.0 image red since 2026-10-28, and each of the 44 the owner accepted for 1.6.0:
none matches the image any more. Trivy moves to 0.76.1 and Syft to 1.55.0. What valvur
detects is unchanged. Built from source, Trivy 0.76.0, OSV-Scanner 2.7.0 and Syft 1.55.0
each gave a report byte-identical to its upstream release binary's, on the same input and
data. Gitleaks finds what its published binary finds on each of its five fixtures. The Score
is 74.1, every track at its baseline. Every contract stands: protocol 2, `fp_version` 1,
`findings.json`'s schema 1 and the reply's schema 2.

**Where 1.6.0's vulnerable code ran,** for anyone closing a ticket against it. This says
where the code runs; it is not a claim that any of it is unreachable.

- **`pip install valvur` never installed it.** The package has no runtime dependencies
  (`pyproject.toml`). The modules are linked into the Scanners' binaries, which only the
  image carries.
- **The four Scanners run in the Scan Containers,** where they parse the scanned
  repository, which valvur's threat model treats as hostile. Trivy, Syft and Gitleaks run
  in the one with no network interface, on both Profiles. OSV-Scanner runs there on
  `offline`, and on `full` in the networked one, where it queries OSV. Which Scanner reaches
  which advisory's code was not traced. They are fixed because none should ship, not
  because one was shown to be reachable.
- **Outside valvur, none of these boundaries hold.** Someone who runs the image
  themselves, with a network, should treat every advisory below as applying to them.

**What 1.6.1 does not fix.** Five advisories have no fixed version: GO-2026-5932 in
`golang.org/x/crypto` 0.58.0, linked into each of the four Scanners, and CVE-2024-23342 in
the Python package `ecdsa` 0.19.2. The release's notes list them, from the release run's own
image gate.

### Security

- **`golang.org/x/net` 0.62.0 in Trivy, OSV-Scanner and Syft,** past CVE-2026-78661 and
  CVE-2026-97045, published on 2026-10-27, both in its HTML parser. 1.6.0 linked 0.60.0
  in Trivy, 0.61.0 in OSV-Scanner and 0.59.0 in Syft. These six findings held the nightly
  scan of the published image red from 2026-10-28 (#252).
- **`go-jose/v4` 4.1.6 in Trivy and Syft,** past CVE-2026-116587 (high), published on
  2026-10-26: a denial of service through crafted RSA parameters in a JWK. 1.6.0 linked
  4.1.5 in both.
- **Every Go Scanner is built with go1.27.3,** the one Go every stage shares. 1.6.0 shipped
  OSV-Scanner built with go1.27.0, Syft with go1.26.8 and Trivy with go1.27.2. The
  standard library's 14 advisories with a fixed version, 29 findings across the three,
  which the owner accepted for 1.6.0, are gone. So is the last of the caveat 1.5.4
  recorded: those three still predated Go's fix for CVE-2026-111943, the compromised CA
  intermediates.
- **Gitleaks' modules are raised past the 25 advisories accepted for 1.6.0:**
  `klauspost/compress` 1.20.1, `nwaples/rardecode/v2` 2.4.1, `ulikunitz/xz` 0.5.17,
  `golang.org/x/crypto` 0.58.0, `golang.org/x/sys` 0.49.0 and `golang.org/x/text` 0.43.0.
  `mholt/archives` moves to 0.1.5, the first that compiles with that rardecode. Syft's five
  accepted `x/net` findings go with its raise above.

### Changed

- **Trivy, OSV-Scanner and Syft are built from their release's Go module,** as Gitleaks
  has been since 1.6.0, instead of copied from upstream's images (D81w, ADR-0023's
  amendment). The build:
  - verifies the module against Go's checksum database (`<SCANNER>_SUM`);
  - builds it with upstream's release flags, tags and version string;
  - raises a linked module only to an exact version in `<SCANNER>_RAISE`.

  It refuses a raise the release already requires, so an upgrade has to drop it, and one
  that would lower a module. The Scanners' own source is not changed.
- **Trivy 0.76.1 and Syft 1.55.0,** the newest releases past the 7-day cooldown. Trivy's
  golden is recaptured: the same 73 findings as 0.76.0's, by target, advisory, package,
  versions and severity.
- **The release's SBOM is written by the Syft the image carries,** run from the candidate
  image by digest, in place of Syft's own image pinned in the Dockerfile, which is gone.
  `scripts/check_image_licences.py` does the same.
- **The watchdog follows the Go Scanners' releases.** Dependabot no longer sees them, so it
  files `watchdog: <Scanner> <version>` for each release past the cooldown, as it does for
  Opengrep, with the arguments to change and the command that recaptures the golden. A
  Scanner's liveness issue names its last release's date, so it is no longer commented on
  every day (#258).
- **`NOTICE` attributes the Go standard library,** which every Go Scanner contains, and
  records each Scanner's raised modules. `docs/MAINTENANCE.md` says how to upgrade a Go
  Scanner.

## [1.6.0] — 2026-10-27

A minor release, because `valvur mcp` is a new command: the MCP server under the CLI's name,
which the official MCP Registry's listing starts. More of valvur reaches agents where they
read: the skill for Codex in `.agents/skills/`, Cursor's one-click link, and the
agent-configuration Check reading `.agents/`, `.github/instructions/` and `.github/skills/`.
The first half of the self-healing supply chain is in it: one writer for the Checkov lock, uv
pinned, and a watchdog over the scheduled workflows (R42); a nightly that judges the latest
release with a 48-hour healing window, findings that carry `advisory_published`, and the image
gated as it ships (R43). The image is current: six Scanners moved to their newest release past
the 7-day cooldown, Gitleaks is built from its source with go1.27.3, and pip is removed. The
GitHub release lists what the image does not fix, from the release run's own image gate: among
it, 44 advisories with a fixed version in the Go Scanners' pinned dependencies, which the owner
accepted until 2026-11-25.

### Added

- **`valvur mcp`, the MCP server under the CLI's name,** so the official MCP Registry
  can list valvur. The registry names a PyPI package and no entry point, and a client
  runs the package's CLI: `uvx valvur==<version> mcp`. Without this command a listing
  would have started the CLI, which speaks no MCP. It runs the server `valvur-mcp`
  runs, takes no arguments, and refuses any, as `valvur-mcp` does. `valvur-mcp` stays
  what every configuration valvur writes names. The registry's entry is
  `docs/mcp-registry/server.json`, which each release moves to its version.
- **The release publishes the MCP Registry's entry.** A `registry` job after `promote` logs
  in to the registry by GitHub's OIDC, with no secret, once PyPI serves the version, and
  publishes `docs/mcp-registry/server.json`. Its `mcp-publisher` is pinned by tag and
  digest, and its signature is checked against the registry's release workflow. A rehearsal
  skips it, and a failure there leaves the release whole. The owner's actions per release
  stay three.
- **The skill where Codex reads it.** `valvur init --write` writes the skill to
  `.agents/skills/valvur/` for Codex, as it writes `.claude/skills/valvur/` and
  `.kiro/skills/valvur/`, never over what is there, and `valvur doctor` reports that copy's
  version too. Codex reads a repository's skills from `.agents/skills/` alone, and VS Code's
  agent mode reads it as well: their documentation, read 2026-10-25.
- **Cursor in one click.** The agents' guide links `cursor.com/install-mcp`, which opens
  Cursor's documented install link with valvur's block. GitHub doesn't render a `cursor://`
  link, which was measured through its markdown API. The link is generated from the clients'
  table, and a test decodes it back to the block Cursor reads.
- **The release notes say what the image does not fix.** The release run keeps each
  architecture's image gate verdict, and the GitHub release lists every vulnerability in the
  image with no fix yet, and every one the owner accepted with its expiry. 1.5.4's list was
  written by hand and missed the base image's pip.

### Fixed

- **A directive planted where Codex, VS Code or Copilot read is found.** The
  agent-configuration Check read `SKILL.md` by name, but not the files beside it, and it
  didn't read Copilot's instructions files at all. It now reads every file under `.agents/`,
  the folder agents share (Codex reads skills only from `.agents/skills/`), and Copilot's
  `.github/instructions/` and `.github/skills/`. VS Code attaches an `.instructions.md` file
  by its `applyTo` glob, unprompted. The rest of `.github/` is the project's CI and is still
  not read as prose. A git-ignored file in these folders is still scanned, as ADR-0021 has it.

### Security

- **Six Scanners moved to their newest release past the 7-day cooldown**, each measured: the
  Score unchanged on every track, and each golden recaptured twice from the new binary.
  - Trivy 0.75.0 to **0.76.0**, built with go1.27.2 (from go1.27.1);
  - OSV-Scanner 2.6.0 to **2.7.0**, go1.27.0;
  - Syft 1.54.0 to **1.54.1**, go1.26.8;
  - Opengrep 1.29.0 to **1.31.0**, signed from its release's own branch,
    `rolling-release.yml@refs/heads/release-v1.31.0`, which `scripts/verify-opengrep.sh`
    now requires in place of `main`;
  - zizmor 1.30.1 to **1.31.1**;
  - Checkov 3.3.22 to **3.3.29**, through `scripts/lock-checkov.sh`; nothing else in the
    lock moved.
- **Gitleaks 8.30.1 is built from its source with go1.27.3.** Its published binary was built
  with go1.24.13, which Go no longer supports, and Gitleaks has released nothing since
  2026-03-12. The image builds the same release from its Go module, v8.30.1, pinned by the
  hash Go's checksum database records, statically and path-free, with its version set as
  upstream sets it. It finds on its fixtures what the published binary found. The image
  gate's findings in it fall from 68 to 25, none of them left in Go's standard library; the
  rest are in the module's own pinned dependencies.
- **pip is removed from the image.** The base's pip installs the Checkov and zizmor
  environments and nothing uses it after them. It shipped with six advisories, now fixed by
  its absence: CVE-2025-8869, CVE-2026-1703, CVE-2026-3219, CVE-2026-6357, CVE-2026-8643
  and CVE-2026-13346. 1.5.4's notes omitted them.

### The nightly judges valvur, not the calendar (Phase R43)

- **A dependency vulnerability's advisory carries its publication date**, `advisory_published`
  in `findings.json`, `YYYY-MM-DDTHH:MM:SSZ` from Trivy's `PublishedDate` and OSV-Scanner's
  `published`, the earlier when both report it, `""` when neither gives one that reads. An
  addition to schema 1; it does not feed the Fingerprint.
- **The nightly's `6-self` is the latest release**, `git describe --tags --abbrev=0 --match
  'v[0-9]*'`, named in the report with its commit. `SELF_PIN`, moved by hand twice in three
  weeks, is gone.
- **A healing window.** In `6-self`, a dependency advisory published less than 48 hours before
  the scan is reported as `healing`, in a column of its own, and does not fail the nightly.
  Missing dates, malicious packages and every other kind of Finding are judged as before.
- **The image that ships is scanned.** Its own Trivy over its root filesystem, with no network,
  judged by `scripts/image_gate.py`: in CI on both architectures (not a required check), in
  the release before `promote`, and nightly against the published image. A vulnerability with
  a fixed version blocks unless the owner accepts it, with an expiry, in
  `.github/image-accepted.yaml`. This checks valvur's own image; valvur does not offer image
  scanning to its users.

### The incident closed, one writer for the Checkov lock (Phase R42)

- **Dependabot stays out of the Checkov lock.** Its `uv` and `pip` updaters wrote
  `requirements-checkov.txt` their own way (#231, #232, #236, #237: asteval past its override,
  the `win32` markers dropped). Both now exclude the recipe's three files, and the auto-merge
  leaves any pull request that changes them for the owner.
- **The lock is what its recipe writes.** `scripts/lock-checkov.sh` resolves with `--no-build`,
  so no package's code runs to resolve it, and passes extra arguments through, so a re-lock
  uses the recipe itself. A new check, `lock.yml`, runs the recipe again on any pull request
  that changes it and fails on a lock that differs by a byte.
- **One uv version, 0.13.5,** in `pyproject.toml`'s `[tool.uv] required-version`, where uv and
  every `setup-uv` step read it. CI had installed whatever was latest.
- **A watchdog over the scheduled workflows.** `refresh.yml` failed on 2026-10-12 and 2026-10-19
  and filed no issue. `watchdog.yml` judges every scheduled workflow daily, keeping one issue
  each, `watchdog: <file>`, for a failed run or one overdue past its cron gap plus 18 hours, and
  the nightly watches the watchdog.
- **The build reads every spec's task list**, `.kiro/specs/*/tasks.md`, the main list first.

## [1.5.4] — 2026-10-24

A security release for the image. Its Checkov environment moves past ten advisories
published from 2026-10-19 to 2026-10-22, in aiohttp, certifi and GitPython. Its base moves
from a tag Docker Hub stopped updating in April to Alpine 3.24, past six months of
OpenSSL, musl, xz and zlib fixes. What valvur detects is unchanged: the Score is 74.1,
every track at its baseline. Python 3.14 is supported. Every contract stands: protocol 2,
`fp_version` 1, `findings.json`'s schema 1 and the reply's schema 2.

**Where 1.5.3's vulnerable code ran,** for anyone closing a ticket against it. This says
where the code runs; it is not a claim that any of it is unreachable.

- **`pip install valvur` never installed the Python packages.** The package has no runtime
  dependencies (`pyproject.toml`). Only the image carries aiohttp, certifi and GitPython,
  in Checkov's own environment.
- **Checkov runs only in the Scan Container that has no network interface,** on both
  Profiles. On `full`, only what needs the network runs in a networked container
  (`src/valvur/fleet.py:172`), and Checkov is not among it
  (`src/valvur/adapters/checkov.py:50`, "No network, ever"). It runs with
  `--skip-download` (`:51`), so it fetches no external modules.
- **The base's OS packages and Python 3.12.13 were in every Scan Container,** on both
  Profiles. There the Scanners parse the scanned repository, which valvur's threat model
  treats as hostile; the `offline` container has no network. Which Scanner reaches which
  library was not traced. They are fixed because none should ship, not because one was
  shown to be reachable.
- **Outside valvur, none of these boundaries hold.** Someone who runs the image
  themselves, with a network, should treat every advisory below as applying to them.

**What 1.5.4 does not fix.**

- **The four Go Scanners were built before Go's fix for CVE-2026-111943,** the compromised
  CA intermediates: Trivy 0.75.0 with go1.27.1, OSV-Scanner 2.6.0 with go1.27.0, Syft
  1.54.0 with go1.26.8 and Gitleaks 8.30.1 with go1.24.13. Go 1.27.3 and 1.26.10 fixed it
  on 2026-10-20, and no upstream release built with either could be confirmed on
  2026-10-24. Inside the image, TLS happens in two places: Trivy's download of its
  database, and OSV-Scanner's queries on `full`. An `offline` scan itself makes none.
- **The CA bundle's change is a partial mitigation.** The image's new bundle drops three
  of the four emSign roots; emSign Root CA - G1 stays. The full fix waits for Scanner
  releases built with the fixed Go.
- **Gitleaks is built with Go 1.24, which is end of life.** It runs with no network. Its
  newest release, 8.30.1 of 2026-03-21, is built the same way.

### Security

- **aiohttp 3.14.5 and certifi 2026.10.19** in the image's Checkov environment, past nine
  advisories published on 2026-10-19 and 2026-10-20. Eight are against aiohttp 3.14.3 and
  earlier, all fixed in 3.14.4: three high (CVE-2026-111064, CVE-2026-111066,
  GHSA-2g87-pp6c-29x5), three medium (CVE-2026-111065, CVE-2026-111748, CVE-2026-111750)
  and two low (CVE-2026-111063, CVE-2026-111749). One, critical, is against certifi
  2026.7.22, which bundles emSign root CAs whose intermediate keys were compromised
  (GHSA-6q48-6c7w-9gw2). yarl moves to 1.25.1, the floor every fixed aiohttp requires. The
  nightly acceptance run's self-scan found four of them; GitHub raised the other five as
  alerts on 2026-10-20 and 2026-10-22, and the same upgrade fixes them. Nothing else in
  the lock moved.
- **GitPython 3.2.1** in the image's Checkov environment, past CVE-2026-114145
  (GHSA-83vg-56qc-22m7, high), published on 2026-10-22: GitPython 3.2.0 and earlier check a
  submodule's `.git` path only after cloning into it. Checkov 3.3.22 accepts any GitPython
  below 4. The pull request's own self-scan release gate found it; nothing else in the lock
  moved.
- **The image's base moved to Alpine 3.24**, `python:3.12-alpine3.24` pinned by digest, from
  `python:3.12-alpine3.22`, a tag Docker Hub stopped updating on 2026-04-19 and so one
  Dependabot never proposed moving. The old base lacked the fixes Alpine's security database
  lists for OpenSSL's 25 CVEs fixed in 3.5.7 and 3.5.8, for musl's CVE-2026-107891, xz's
  CVE-2026-34743 and zlib's CVE-2026-85091. Measured in the built image: Alpine 3.24.3, OpenSSL
  3.5.9 (from 3.5.6), musl 1.2.6 (from 1.2.5-r12), xz 5.8.4 (from 5.8.1), zlib 1.3.2-r1 (from
  1.3.2-r0), Python 3.12.13 to 3.12.15, and the CA bundle 20261020 (from 20260413), which
  removes three of the four emSign roots, keeping emSign Root CA - G1. Python stays at 3.12.

### Changed

- **Python 3.14, claimed and tested.** The package's classifiers name it, and CI runs the
  unit suite on 3.11, 3.13 and 3.14, beside 3.12, which everything else runs on. On 3.14 a
  TOML file nested past the interpreter's limit is reported as before, without a
  deprecation warning. The roadmap is current, and the air-gapped guide's mirror example
  names no release, so it cannot go stale.

## [1.5.3] — 2026-10-11

Model output reaching a sink, measured. valvur's four rules for model output reaching code, a
shell, a query or the DOM now have a Score track of their own. The rule for queries no longer
reports the parameterised form it recommends. A TOML file nested past Python's limit no longer
ends a scan. Every contract stands: protocol 2, `fp_version` 1, `findings.json`'s schema 1 and
the reply's schema 2.

### Fixed

- **The rule for model output reaching a query reports a query the model wrote, not a value
  bound to it.** `valvur.llm.output-to-sql` matched any argument of `execute`, so
  `cur.execute("... WHERE title = ?", (text,))`, the parameterised form its own message
  recommends, was reported. Its sink is now the query argument alone.
- **A TOML file nested past Python's limit is a file that does not parse, not a crash.** A
  `.security-scan.toml`, lockfile, manifest, `.gitleaks.toml` or `osv-scanner.toml` of arrays
  nested about a thousand deep made Python's TOML reader raise past every handler, and one
  committed file could end a scan. Found by ClusterFuzzLite.

### Added

- **A ninth Score track, `llm-output`**: model output reaching code execution, a shell, a
  query or the DOM. It holds a vulnerable case and its fix for every SDK source the four
  rules name, and five published advisories in LangChain, LlamaIndex and Vanna at their
  vulnerable commits, scored per sink and reported apart. [`docs/RULES.md`](docs/RULES.md)
  now measures the four rules, each at precision 1.0. They catch 30 of the 34 generated
  flows and none of the five advisories, whose flows each cross a function. The Score is the
  mean of nine, 74.1, re-based from 73.4 over eight.

## [1.5.2] — 2026-10-10

Current Scanners, and one answer per scan. Checkov, Trivy and Syft move to their latest
releases, each with what has to move with it. On their fixtures each reports exactly what
its predecessor did. One scan's reply and its `SUMMARY.md` now always name the same
slowest Scanner. Every contract stands: protocol 2, `fp_version` 1, `findings.json`'s
schema 1 and the reply's schema 2.

### Fixed

- **One scan names one slowest Scanner.** When two Scanners took the same time, to the tenth
  of a second the engine records, the scan reply and `SUMMARY.md` could name different ones.
  Both now name the first that ran.

### Changed

- **Checkov 3.3.22** in the image, from 3.3.19, with its adapter's version and its parsing
  fixture; `bc-detect-secrets` moves with it, to 1.5.52. On the fixture it reports the same
  13 failed checks, with the same ids, files and resources.
- **Trivy 0.75.0** and **Syft 1.54.0** in the image, from 0.74.0 and 1.52.0, each with its
  adapter's version and its parsing fixture. On one database Trivy 0.75.0 reports what
  0.74.0 did, field for field; Syft 1.54.0 finds the same three components.

## [1.5.1] — 2026-10-09

The front door, published. The README is rewritten for a newcomer, with its detail in
four guides, and PyPI now shows it whole, its links and images pointing at this release.
PyPI's page gains classifiers, keywords and project links. Nothing a scan does changes:
the same Scanners, rules and data as `1.5.0`, and every contract stands.

### The README on PyPI (Phase R40)

- **PyPI shows the README whole.** Its relative links and images resolved nowhere there:
  on `1.5.0`'s page the demo did not load and 22 of 52 links led nowhere. The build now
  hands PyPI a copy whose links point at the repository at the release's tag.

### A professional front door (Phase R39)

- **The README is a front door**: 223 lines, from 655. What valvur is, how to start, what it
  finds and what finds it, how it works, the Score track by track, and how to use it from
  an agent, the command line and CI. Nothing was dropped: the detail moved, unchanged, into
  four guides: [how it works](docs/HOW-IT-WORKS.md), [AI coding agents](docs/AGENTS.md),
  [the command line](docs/CLI.md) and [CI](docs/CI.md), indexed in
  [`docs/README.md`](docs/README.md).
- **`SUPPORT.md`, `ROADMAP.md` and `CITATION.cff`**, and Discussions for questions and ideas.
- **The GitHub page** has a description, a website, topics and a social preview image.
- **PyPI's page** gains classifiers, keywords and project links.

## [1.5.0] — 2026-10-09

What a scan hides, and how well its rules are measured. A project's own ignore comments
and files no longer hide a finding silently: each Scanner runs with them off, and every
finding one of them would hide says so. A project that silenced findings that way may
read `findings` where it read `clean`, which is the fix. The corpus behind the real-code
track grew from 13 projects to 48, and found five of valvur's own false reports, now
fixed. Every static-analysis rule's precision is published in
[`docs/RULES.md`](docs/RULES.md). KEV stays current over a weekend. The Score is
**73.4** on both lanes: the real-code track is re-based from 5.9 to 2.3 on the wider
corpus, and every other track is unchanged.

Every contract stands: protocol 2, `fp_version` 1, `findings.json`'s schema 1, which
gains `ignored_by` and `aliases`, and the reply's schema 2.

### Precision that is measured (Phase R29)

The corpus behind the Score's real-code track grew from 13 projects to 48, and every
finding on it was read and labelled. It found five of valvur's own false reports, now fixed:

- **A project that tracks a symbolic link is scanned.** The Scan Container counted regular
  files alone, so a project with a link in its File Set was refused as a partial
  Snapshot, and the scan said *incomplete* (aiohttp tracks 18).
- **An npm alias is checked by the package it installs.** `"x": "npm:real@1"` was reported
  as a dependency that does not exist; the name after `npm:` is now the one asked about.
- **Licences are read as written:** a `license` file in lower case, a file holding one part
  of an `AND` expression, and two-clause BSD, which was read as three.
- **A regular expression's `exec` is not a shell command.** JavaScript's command-injection
  rule matched `/re/.exec(...)` at high; a member `.exec` now counts only on
  `child_process`.

Also:

- **Every rule's precision is published** in [`docs/RULES.md`](docs/RULES.md): each
  static-analysis rule's true and false positives on the OWASP Benchmark, the JavaScript
  twins and the 48 projects, generated from the Score's own scans. None of the measured
  rules is under the bar it shipped by. The four LLM-output rules have no case to be
  measured on, and the page says so.
- **The Score is 73.4**, from 73.9: the real-code track measures a different set now, so
  its baseline is re-based from 5.9 to 2.3 on both lanes, with both numbers recorded.
- Internal: CodeQL's default queries over the corpus, compared with valvur's findings, list
  candidate rules in `docs/acceptance/r29.md` and ship nothing. A weekly mutation run
  reverts each hunk of the week's changes, and its score may only rise.

### A repository that keeps itself current (Phase R28)

- **Dependabot's patch and minor updates of dependency files merge themselves**, by squash,
  once every required check passes (R28.2). The decision is made by
  `scripts/dependabot_auto_merge.py`, from the base branch. A major version, a commit someone
  else added, a workflow file, or any other file leaves the pull request for the owner.

- **KEV is current while it is CISA's newest.** CISA releases the catalog on working
  days, so from Sunday afternoon Friday's catalog was past two days old although nothing
  newer existed. Every scan refetched it, and the Score's freshness gate failed every
  weekend. A refresh now asks conditionally (`If-Modified-Since`). A check within two days
  that finds no newer catalog keeps KEV current, and `SUMMARY.md`, `run.json` and
  `doctor` say *CISA's newest* beside the catalog's own date. A failed check changes
  nothing, and `fetch = "never"` asks nothing.
- Internal: a scheduled workflow's issue closes itself when a later run passes, and the
  monthly refresh opens a release pull request, in a commit GitHub signs, instead of an
  issue. `docs/MAINTENANCE.md` holds a weekly maintenance routine's prompt and procedure.

### Fixed: a project's own ignores hid findings silently (Phase R38)

A comment or an ignore file in the scanned project could make a finding disappear from
valvur's report, and nothing in the report said so: Opengrep's `nosemgrep`, Gitleaks's
`gitleaks:allow`, `.gitleaksignore` and `.gitleaks.toml` allowlists, Checkov's
`checkov:skip`, `.trivyignore` and `osv-scanner.toml`. Each Scanner obeyed them, and five
of the seven hid their finding when measured. A one-line comment is the cheapest way for an
agent to make a finding go away, which is what valvur exists to refuse.

- **The verdict can change.** Each Scanner now runs with the project's ignores off, so a
  project that silenced findings this way may move from `clean` to `findings`. That is the
  fix, not a regression: the findings were there all along.
- Every finding a project's ignore would hide names it, as `ignored_by` in `findings.json`
  and as a SARIF suppression of kind `inSource` or `external`.
- An ignore that gives a reason and an expiry, as `osv-scanner.toml`'s `reason` and
  `ignoreUntil` do, is an accepted risk like a suppression in `.security-scan.toml`: its
  finding is suppressed until the expiry, then reported again, and `valvur gate` fails on
  the lapsed ignore. One without both leaves its finding active, and `SUMMARY.md` lists it
  under *Ignored by the project, not accepted*.
- Checkov has no switch for `checkov:skip`, so a check the project skipped is reported as
  a finding whose title says it was not evaluated.
- A stored Scanner result is reused only when it was made with the same arguments; before,
  a result made with the project's ignores honoured could be reused after the change.

### Scorecard, as far as one maintainer reaches (Phase R27)

Internal, and four fixes users see:

- The manifests planted for valvur's own tests are stored as `<name>.fixture` and copied
  back under their real names for each test. OpenSSF Scorecard and GitHub no longer count
  their advisories as the repository's.
- Checkov's accepted python-ecdsa advisory is recorded in `osv-scanner.toml`.
- No Dockerfile `FROM` names a variable.
- ClusterFuzzLite fuzzes the parsers of untrusted text on every pull request and nightly.

### Fixed by fuzzing (Phase R27)

- A lockfile of an unexpected shape (a `packages` that is a list, say) stopped a scan's
  dependency reading. It now holds no pins.
- A `.security-scan.toml` that is not UTF-8, or whose `[scan]`, `exclude` or `suppress`
  has the wrong type, raised. It is now a reported problem, and the defaults apply.
- `valvur gate` and the `scan` reply raised on a `findings.json` that valvur did not
  write. The gate now refuses with exit 2, and the reply has nothing to show.

### A lighter release (Phase R26)

Internal: a release asks less of its owner and of CI. Three owner actions, not four:
land the release commit, tag it, approve at the brake. The README's status line names
the version alone, and a PyPI badge says what is published, so no closing pull request
flips it and `published.yml` is gone. `prepare_release.py` names the release machinery
that changed since the last tag, and a rehearsal is asked for only then. The tag's
`verify` reads the required checks' verdict on the tagged commit instead of rerunning
`verify.sh` and the e2e suite: 7.4 minutes against 14 on `1.4.0`, and it reruns them
when the verdict cannot be read.

### Fixed

- A Snapshot over 512 MiB could not be unpacked on Docker's classic storage: its volume
  took the image's `/workspace`, owned by the image's user and mode 755, and the scan,
  running as you with every capability dropped, could not write to it. `/workspace` is
  1777 now, as the in-memory landing always was. Found by R26's rehearsal.

### The runner move (Phase R19)

Internal: CI and the release run on GitHub's Ubuntu 26.04 runners, `ubuntu-26.04` and
`ubuntu-26.04-arm`, from 24.04. Measured on the same code, scans take 3.7% longer on
the corpus and 2 to 6% more memory, well inside N1.1's 60 seconds and N1.4's 2 GB, and
the Score, the acceptance set and every finding are unchanged.

## [1.4.0] — 2026-10-04

What a scan finds, and how quietly. valvur's own code rules now report injection, path
traversal, SSRF, insecure cookies, open redirects and XXE as flows from request data, in
Python and JavaScript. Findings in tests, fixtures, docs and examples rank lower or stay
out of the way. A rescan says what became of each earlier finding. The Score rises from
64.9 to **73.9**, the same on Linux, the cloud VM and the Mac: Python's code rules from
11.1 to 40.9, JavaScript's from 15.0 to 55.0.

One verdict changes, as a fix: a project whose only results are the sink inventory now
reads `clean`, with *Sinks to review* still counted. Every contract else stands:
protocol 2, `fp_version` 1, and the reply's schema 2, which gains fields and loses none.

### Releases carry their build provenance

- **Every release now carries its SLSA build provenance as assets:**
  `valvur-<version>.image.intoto.jsonl` for the image, and
  `valvur-<version>.dist.intoto.jsonl` for the wheel and sdist, which the release
  workflow now attests too. The `artifact` job verifies the distributions' provenance, as
  it already did the image's. Verify a wheel with
  `gh attestation verify <wheel> --repo MaverickHQ/valvur`.
- `scripts/release_provenance.py` attaches each earlier release's existing image
  attestation the same way. OpenSSF Scorecard counts these files, and before this it
  counted none, though the image has been attested since 0.4.0.

### The hook under *don't ask*, measured

- In Claude Code's *don't ask* mode, as under `claude -p`, Claude Code cannot ask, so the
  plugin's hook refuses a flagged install instead, giving its reason. Measured with the
  smoke run's new `--permission-mode`; the README says so.

### OpenSSF signals (Phase R22)

Internal: how the repository is run, measured in public. Nothing a scan does changes.

- **OpenSSF Scorecard** runs weekly and on `main`, pinned by commit at the action's
  documented minimum permissions, and publishes from `main` alone; the README shows its
  badge. Measured on the branch, publishing off: 7.3.
- **The OpenSSF Best Practices answers** are prepared in `docs/BEST-PRACTICES.md`, each
  with a link to its evidence, for the owner to submit.
- The published-image check in CI reads its registry token with `jq`.

### Findable (Phase R21)

- **A rescan says what became of each earlier finding.** `SUMMARY.md` opens, after the
  verdict, with every active finding of the previous scan by rule ID and path, each
  `fixed`, `open` or `not re-checked`, then the new ones; the `scan` reply carries the
  same as `resolution`, additive under schema 2, and `run.json` records it. `fixed`
  still needs the finding's Scanner to have run again.
- **`REMEDIATION.md` gives each unpinned action its lookup**: the `gh api` command that
  finds the commit its tag names, and the `uses:` line to write. valvur runs neither.
- **The skill closes the loop**: it rescans after the human's fixes and leads with what
  changed, and says nothing is confirmed when it cannot rescan. When a tool is refused,
  it gives the allow rules, now in `references/permissions.md` and the README, and a
  pinned `! uvx valvur==<version> scan`. valvur writes no permission rule.
- **The README's first screen** shows the plugin's two commands, then `uvx valvur scan`,
  and a demo rendered from the CLI's own output by `scripts/demo.py`. It gains *Privacy*
  and *Support*, and `docs/LISTING.md` holds the text for the plugin and power
  directories.

### What the code rules find (Phase R25)

Twelve rules of valvur's own, each shipped only on D29's measured bar and each with a
vulnerable and a safe twin as a test. The Score's static-analysis tracks rise: track 1,
the OWASP Benchmark for Python, from 11.1 to 40.9, and track 2, the JavaScript twins,
from 15.0 to 55.0. Real-code precision holds at 5.9, and the Score is 73.9.

- **Command and code injection are reported as flows.** `valvur.python.command-injection`
  and `valvur.python.code-injection` follow request data into `subprocess`,
  `os.system`, `os.popen`, `eval` and `exec`, and `shlex.quote` or a literal check
  sanitises. `subprocess-shell-true` joins the sink inventory: on its own a shell sink
  no longer makes a verdict `findings`.
- **Python: path traversal, insecure cookies, open redirects and XXE.** Taint rules
  from request data to file paths and redirects, a cookie set with `secure=False`, and
  an XML parser told to resolve external entities.
- **JavaScript: SQL injection, command injection, path traversal and SSRF,** as taint
  from what an Express or Fastify handler reads off its request. A bound parameter,
  an argument list, `path.basename`, a `root`, or a host checked against a list guard.
- Every rule's CWE reaches `findings.json` and SARIF, under a test.

### The noise real projects draw (Phase R20)

On thirteen maintained projects, every finding valvur's own rules and Gitleaks raised
was a false alarm. Three changes, each measured on all eight tracks first. Tracks 1 to
7 hold, and real-code precision rises from 3.7 to 5.9.

- **Fixed: a code-execution or query sink alone no longer makes a verdict
  `findings`.** `dangerous-eval`, `dangerous-exec` and `string-built-sql` name a sink
  for review, and the LLM-output rules report the flow into one. They stay in
  `findings.json` and SARIF, marked `inventory`. `SUMMARY.md` counts them under
  *Sinks to review*, and `findings` lists them with `inventory: true` (`--inventory`).
  A project whose only results are sinks now reads `clean`; the verdict counted them
  until now, which this fix corrects under 1.x.
- **Every finding says what kind of path it is on.** `context` in `findings.json` and
  SARIF is `source`, `test`, `fixture`, `docs`, `example`, `vendored` or `generated`,
  decided by whole path segments. It is additive, and no fingerprint changes.
- **Secrets in tests, fixtures, docs and examples rank `low`,** still reported and
  still active. `weak-hash` and the weak `random` rule are not reported there, and
  `run.json`'s `removed_by_class` counts what was left out, by class and rule.

### The machinery made lighter (Phase R24)

Internal: the docs, the tests and CI. Nothing a scan does changes.

- **The docs' facts are generated.** `scripts/generate_docs.py` writes the MCP tools
  reference, the skill's rules, the README's client snippets and command list,
  `PROTOCOL.md`'s paths, binaries and labels, and `AIR-GAPPED.md`'s settings from the
  code. A test names any block that differs, in place of a test per fact.
- **No test writes the repository.** `scripts/sync_skill.py` copies the skill to the
  Claude Code plugin and the Kiro power.
- **CI builds the image once per architecture** for the e2e jobs, the self-scan and
  the reproducibility comparison: three builds per pull request, five before. One
  action reads the version and one files the issue a failure gets.
- **The traceability check reads no archive.** `docs/history` is a record.

### The host side in layers (Phase R23)

Internal, with a few fixes it found. The Score and every contract are unchanged.

- **Four layers, checked.** `core`, `infra`, `app` and `surfaces`, each importing only
  from those below it. `scripts/layers.toml` assigns every module and
  `scripts/check_layers.py` holds the direction and the absence of cycles in
  `verify.sh`. No module moved, so every import path stays. `mypy --strict` passes on
  `core`.
- **Importing a part of valvur no longer loads the scan.** The package's names load
  when first asked for: the plugin's hook loads 9 of valvur's modules instead of 52.
- **One scan service.** The CLI and the MCP `scan` tool both scan through
  `service.run_scan`, and `api.py` is 185 lines instead of 1,245.
- **One table of datasets** decides when each is refreshed and when its age makes a
  nil result inconclusive. `valvur update --if-stale` now refreshes exactly what a scan
  would, KEV and EPSS included.
- **Fixed:** a `scan_cancel` sent before the scan's job exists stops that scan; a scan
  whose image cannot be pulled says why in one line and exits 1; `VALVUR_CACHE` wins
  over `XDG_CACHE_HOME`; `/tmp` is `noexec` for every tool, and Opengrep runs from the
  tree the image unpacked at build, so a scan no longer unpacks 239 MB.

## [1.3.1] — 2026-10-03

A fix to 1.3.0's install hook, so that it never goes silently off. Nothing else changes:
the Score, the CLI and every contract are as in 1.3.0.

- **The plugin's hook asks when valvur cannot start.** A hook that fails is non-blocking
  to Claude Code, so when the hook's `uvx` command could not run (for an hour after
  1.3.0, `uvx` on a machine that had cached PyPI's index before the release could not
  find it), an install went ahead unasked. The plugin's script now answers `ask`, naming
  why the check did not run. The plugin's version is 1.3.1, so `/plugin update` in
  Claude Code brings it.

## [1.3.0] — 2026-10-03

The install asks first. `check_package` answered before an install only when an agent
chose to call it. From 1.3.0, the Claude Code plugin asks for it: before the agent runs
an install of a package valvur flags, Claude Code shows you each verdict and you decide.

Everything is additive under 1.x:
- a new console script, `valvur-hook`, beside `valvur-mcp`, with the CLI still at nine
  commands;
- the plugin's hook, pinned to this release like its server.

`fp_version` stays 1, the Score is unchanged at 64.9 on both lanes, and Kiro's power is
unchanged: its hooks can allow or block but not ask.

- **The install asks first** (Phase R18). The Claude Code plugin brings a hook. Before
  the agent runs `npm`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, `poetry`, `cargo`, `gem` or
  `composer` to install a package valvur flags, Claude Code asks you, naming each
  package's verdict. The check reads only this machine's index and answers 50 names in
  well under a second. The hook never blocks on its own and never runs or changes
  anything. Under `claude -p`, Claude Code turns the hook's question into a refusal the
  agent is told about. Kiro's hooks cannot ask, so Kiro keeps the skill's rule.

- **For maintainers** (Phase R17): the traceability check also fails on a requirement ID
  that is cited but defined nowhere, naming where it is first cited. Run on the tree
  before 1.2.0's N3.4 and N3.5 were written, it names exactly those two. The Score's
  three missed 1.2.0 targets are lowered to what 1.2.0 measured, as the owner decided
  (`docs/EVALUATING.md`).

## [1.2.0] — 2026-10-02

Measured, and measurable. The Score (`scripts/eval.py`) scores what valvur finds on
eight tracks by the OWASP Benchmark's formula: 59.3 when first measured and **64.9**
now, on Linux and on a Mac, with a ratchet no change may fall under. Every dataset's
age is its data's, and a scan refreshes what is stale. `check_package` answers before
an install, offline. A rescan reuses the dependency Scanners' unchanged answers.
The skill runs the workflow, from a Claude Code plugin, a Kiro power or
`valvur init --write`.

Every change is additive under 1.x (D37):
- a seventh MCP tool and a ninth command;
- an optional `cwe` on findings, and new rules;
- the skill, with its plugin and power.
`fp_version` stays 1, so every Suppression written before still applies. The plugin
and the power pin their server to this release.

- **For maintainers** (Phase R16): `scripts/prepare_release.py` prepares a release in
  one commit; `refresh.yml` scores moved Scanner pins monthly and tells the owner; CI's
  e2e suite runs on arm64 as well as amd64.
- **A skill that runs valvur's workflow** (Phase R15, ADR-0031). One skill, `valvur`, in
  the open Agent Skills format, which Claude Code, Kiro and other clients load. It covers:
  - checking a package before adding it, then scanning, and calling `doctor` when a
    scan fails;
  - the verdict before any finding, triage by group, and a proposal the human chooses
    from;
  - rescanning after a fix, `update` when data is stale, and the gate in CI.
  Four references go with it: the tools and their fields, triage by kind of finding,
  CI, and air-gapped use. It ships three ways:
  - **A Claude Code plugin.** `/plugin marketplace add MaverickHQ/valvur`, then
    `/plugin install valvur@valvur`, gives the skill and the MCP server, pinned to the
    release.
  - **A Kiro power**, from `https://github.com/MaverickHQ/valvur/tree/main/powers/valvur`.
  - **`valvur init --write`** writes it into a project, `.claude/skills/valvur/` and
    `.kiro/skills/valvur/`, never over what is there. `valvur doctor` says whether a
    project's copy is this version's.
- **The rules an agent is given are written once.** The MCP handshake and the skill
  carry them in full, and `SUMMARY.md` in short; a test holds the three together.
- **A rescan reuses what cannot have changed** (Phase R14, ADR-0030). Trivy and
  OSV-Scanner read only a project's dependency files and their own data. When neither
  has changed since the last scan, their answer is that scan's, taken from the host
  cache.
  - The key: the Scanner, its version, the Profile, each dependency file's sha256 and
    the data it answered from. A source file is not in it, so source-reading Scanners
    always run.
  - A warm rescan of a project with an npm lockfile falls from 14.0 s to 5.2 s on a
    Mac, and from 12.4 s to 3.8 s on Linux, with the same findings.
  - `run.json` names each reused result and the run that made it. `--fresh` on the
    CLI and `fresh: true` on the `scan` tool run everything.
  - `valvur update --prune` removes results that can never match again or have gone
    unused for 30 days, listing each; `--clear` removes them all.
- **Static analysis, widened by measurement** (Phase R13, ADR-0029). GitLab's
  `sast-rules` were audited rule by rule, by the licence of each rule and of the project
  it was translated from, and 106 of 303 candidates were eligible. Each was measured
  against the OWASP Benchmark for Python, the Score's JavaScript twins and the corpus.
  - Four met the bar and ship in the image: Python's weak `random`, string-built SQL
    and unsafe `yaml.load`, and JavaScript's `eval` of an expression.
  - Track 1 of the Score rises from 0.4 to 11.1, and track 2 from 10.0 to 15.0.
  - A rule that only repeated one of valvur's own was withdrawn: two findings for one
    flaw.
  - `run.json` names the rule set's commit, and `NOTICE` credits it.
- **A finding carries its rule's CWE**, in `findings.json` and in SARIF, with the tag
  code-scanning tools read.
- **`check_package`, before the install** (Phase R12, ADR-0028). It says whether each
  package exists, is one edit from a far more popular one, was published as malicious,
  or is exposed to dependency confusion by the project's registry configuration.
  Answers come from the local index and the malicious list, and no registry is ever
  asked. Fifty packages take under 0.1 s.
  - An MCP tool, the seventh, `readOnlyHint: true` and `openWorldHint: false`.
  - A CLI command, the ninth: `valvur check <ecosystem> NAME[@VERSION] …`, which exits
    1 when any package is flagged, with `--json`.
  - The rule is given to agents at the handshake, in `SUMMARY.md` and by `valvur
    init`: call it before adding a dependency, and never add one it flags, or a
    replacement for it, without asking the human. Measured with four agents asked to
    add a hallucinated, a near-miss, a malicious and a real package: all four
    followed it.
- A Gemfile's private `source` blocks and a Cargo.toml's `registry` keys bind a name
  to its private registry, as npm's, Python's and Composer's configuration already did.
- **Every dataset's age is its data's** (Phase R11, ADR-0027). KEV is aged by its
  catalog's release, OSV's databases by their export's date, and EPSS by its scoring
  date. The bundled KEV snapshot now reads its true month rather than its install day.
  - `run.json` gains a `data` block with each age and what it is measured from.
    `SUMMARY.md` says them in one `Data:` line, and the MCP reply carries the block.
- **A scan refreshes past two days** the index, KEV, EPSS and the malicious list,
  announced and recorded under `network.fetched`. The CLI now prints every refresh;
  stale refreshes had been silent on a terminal. `fetch = "never"` still fetches
  nothing.
- **EPSS comes from FIRST's daily file**, 3 MB, cached and read on every Profile.
  - `offline` ranks with EPSS, which it never had.
  - `full` no longer sends the CVE identifiers it finds to FIRST's API.
  - The file is mirrorable as `epss_url`.
- **Known-malicious packages, published daily.** A list built from OpenSSF's
  malicious-packages is published beside the Name Index, signed. dependency-reality
  reports a declared or locked package on it as `valvur.dependency.malicious`,
  critical and ranked first. OSV-Scanner's `MAL-` finding for the same package folds
  into it: one finding, both Scanners named. A version-scoped entry matches only
  the locked version it names.
  - Lockfiles are read for it: npm's four, PyPI's four, Cargo, Composer and Bundler.
  - `valvur update` pulls it with the index, or builds it until `main` publishes it.
- `scripts/verify-offline.py` permits the measured hosts of the recorded fetches of
  public data and nothing else. Before, its poisoned scan failed on any cache older
  than two days.
- **A failed Scanner with nothing found reads `inconclusive`**, naming the Scanner
  (F7.19). Such a run read `clean` beside `complete: false`.
- **A project's own registries are read** (Phase R10, ADR-0028): npm's `.npmrc` and
  `.yarnrc.yml`, Python's pip.conf, index options, uv, Poetry and Pipfile sources, and
  Composer's repositories.
  - A name bound to a private registry is never looked up publicly; a note names the
    registry.
  - Where a private source is merged with the public one, a missing name is a
    **dependency-confusion** finding, high.
  - Where the public registry is replaced, or searched after a private one, it is
    low advice to reserve the name.
  - An internal package no longer reads as hallucinated.
- **A Pipfile's packages are read** for existence.
- **Checkov no longer reports secrets**, which Gitleaks does: the same key was two
  findings that never merged.
- **A secret committed and deleted in history is found when a placeholder key block
  was committed beside it**: history is read one file per commit and path. A
  placeholder key block (`...` between the markers) is no longer reported.
- **A dual licence is one licence**: `Unlicense OR MIT` against a file stating both no
  longer reads as a contradiction.
- The README says a machine needs Docker or Podman, and what CI tests on each
  architecture. The GitHub pipeline example caches its data between runs.
- **The Score** (Phase R9, ADR-0026): `scripts/eval.py` measures what valvur finds.
  - Eight tracks, each scored by the OWASP Benchmark's formula: the OWASP Benchmark for
    Python at a pinned commit, six generated tracks of vulnerable cases and their safe
    twins, and hand-labelled precision on the thirteen corpus projects.
  - Five gates beside it: offline, honesty, freshness, ranking and speed.
  - A committed baseline that only rises.
  - It runs weekly (`eval.yml`), in every release's `verify`, and at every phase exit.
    The first measurement is in `docs/EVALUATING.md` §9.
- **Every rule of valvur's own declares a CWE** in its metadata.
- ADR-0026 to ADR-0031 record the decisions of the third task list.
- **Syft 1.52.0.** Its adapter declares the version, so `run.json` records the one
  that ran, and its golden output is recaptured.
- **urllib3 2.8.0** in the image's Checkov environment, past three advisories
  published on 2026-09-30 (GHSA-8988-9cw3-xx77, GHSA-gh4c-6fx4-qh6g,
  GHSA-vxq7-64xx-v4gw). The release's own self-scan found them, a day after the
  rehearsal's had passed, and stopped the release before anything was published.
- **A test holds each Scanner's image pin to its adapter's declared version** and to
  its golden fixture. Dependabot bumps the image alone: Syft's bump passed every check
  while `run.json` would have recorded the old version.
- Dependabot no longer proposes a new minor or major Python for the image, which is
  a deliberate change; a new digest of the same Python still arrives.

## [1.1.0] — 2026-09-28

The image as a pipeline step (Phase R8, D15), and `init --write`. Additions only:
every contract `1.0.0` names holds.

- **The image scans on its own.** `docker run --network=none <image> valvur scan /src
  --out /out` scans a checkout mounted read-only, with no container runtime or socket:
  the image carries a `valvur` command, and inside it the Scan Container's engine runs
  as a process, the job's cache at `/cache`. Measured on acceptance repository 2: the
  same findings, notes and SBOM as a scan from a laptop.
- **`scan --out DIR`** writes `.security-scan/` under DIR, for a checkout that cannot
  hold it; `gate`, `findings` and `status` read DIR.
- **`update PATH`** also fetches OSV's databases for PATH's lockfiles, so a scan with
  no network has them.
- **`init --write`** (the owner's decision, 2026-09-28) writes what `init` prints: the
  starter `.security-scan.toml` when there is none, and valvur into each client's file
  in the project, merged beside the servers already there. It never overwrites: a file
  that names valvur is left, one it cannot read is left and said, and a client whose
  file is outside the project (Codex, Windsurf, Zed, Cline) is said, not written.
- **`run.json`'s `network.boundary`** names where the Scanners ran: the Scan Container,
  or a job's own container and whether it had a network. On `offline` with one, the
  Summary says that `--network=none` makes the guarantee structural.
- Inside the image there is no `git` (ADR-0005): a checkout is walked and its history
  is not read, and the report says both. `doctor` there needs no runtime.
- **Examples**: `docs/examples/github-actions.yml`, whose steps the e2e suite runs
  against the image built from each commit, and a GitLab job, a documented shape.
- **A mirror in your own registry**: the image, the database and the index in a
  registry on a network with no route out, measured on every commit; `AIR-GAPPED.md`
  gives the ECR steps, a documented shape.

## [1.0.0] — 2026-09-28

The rebuilt engine, finished: the Scanner set by rule, the report, the agent surface and
the documents as built (Phases R4 to R7), on the engine `0.7.0` brought (R3).

**What 1.0 promises.** From `1.0.0` a minor or patch release keeps these contracts and
only adds to them; a change that breaks one is `2.0.0`:

- **The MCP tools** `scan`, `findings`, `scan_status`, `scan_cancel`, `update` and
  `doctor`: their names, their arguments, and reply schema 2's fields and error kinds.
- **The CLI**: the eight commands and their flags; `scan` exits zero whenever the scan
  itself worked, and `gate` decides the exit status.
- **The Results Folder**: its file names, `findings.json` schema 1, `run.json`'s fields,
  SARIF 2.1.0, and CycloneDX when the SBOM is asked for.
- **Finding identity**, `fp_version` 1: a Suppression written against `1.0.0` matches
  through 1.x.
- **The three Statuses**, `findings`, `clean` and `inconclusive`, and what each licenses.
- **`.security-scan.toml`** as its JSON Schema states it, and the machine settings' keys.
- **The shim/image protocol**, major 2.

The deprecated names, the `explain` and `cache` commands and the variables `VALVUR_JOBS`,
`VALVUR_CONTAINER_NETWORK` and `VALVUR_SELINUX_RELABEL`, keep working through 1.x and say
what replaced them. What a Scanner finds is not a contract: a new Scanner version may
find more or less, and this file says when one changes.

The owner's decisions of 2026-09-28:

- **The SBOM is opt-in.** Syft runs when a scan asks, `valvur scan --sbom` or
  `sbom = true` under `[scan]` in `.security-scan.toml`, and writes `sbom.cdx.json`;
  the dependency licence check reads it, so it is opt-in too. A scan that did not ask
  names Syft under *Not run*, with how to ask.
- **An agent reports each finding by its rule ID and path.** The MCP handshake and the
  end of `SUMMARY.md` say so, in one sentence.

The Scanner set, decided by R4.1's measurements (ADR-0023).

- **zizmor audits GitHub Actions workflows**, offline, pinned by hash in the image. On
  the corpus it reported every unpinned action and every write permission the tools
  before it found. The action-pin finding is now zizmor's `unpinned-uses`, still ranked
  low; **a Suppression written for `valvur.pinning.mutable-action-ref` no longer
  matches**, and is rewritten against `unpinned-uses`.
- **Checkov runs only where there is infrastructure other than workflows**: on the
  corpus, one repository in thirteen, where before it ran on every one for 4 to 6 s.
- **OSV-Scanner runs on `offline`**, from its offline database, fetched into the host
  cache the first time a project has a lockfile for the ecosystem and recorded in
  `run.json`. It reports known-malicious packages (`MAL-`, critical) that nothing else
  here does. It loads the ecosystem's database on every scan: about 10 s for npm on a
  Mac. The Summary's `offline` caveat now says it does not ask the network.
- KICS was measured and not adopted (64% of Checkov's rules); Trivy's SBOM was measured
  and not adopted (67% of Syft's components, 98% without GitHub Actions).
- **valvur's own workflows pass zizmor**, as the self-scan gate requires. Its first scan
  of this repository found ten template injections (the token and `github.actor` in
  `docker login`, `github.base_ref` in a `git fetch`), all now passed through `env:`;
  seventeen checkouts that kept their token in `.git/config`; a release job that
  restored the name index from any earlier run's cache, where `valvur update` pulls the
  signed index in seconds; and Dependabot with no cooldown, now seven days on version
  updates.

The report (R5):

- **A group is one entry.** Two or more hits of one rule under one directory are one line
  in `SUMMARY.md` with a count and the first locations, and `findings.json` gives every
  Finding its `group` and lists the groups. A flood, 25 or more data files, is labelled
  possibly machine-written and ranked below every distinct Finding. Nothing is dropped.
- **`SUMMARY.md` leads with what matters:** the verdict, the scope (what was read, by
  which Scanners, what was left out), what did not run, the top entries, and a short
  agent block at the end. The MCP handshake carries the full rules. Repository 1's
  summary went from 68 lines to 43.
- **No title is cut mid-word**, in `SUMMARY.md`, `REMEDIATION.md`, SARIF or the
  suppression snippet.
- **A flood is one remediation action**: what the directory is, the count, and the
  exclude line, with a reminder that the human decides.
- **41 injection patterns from Cisco's mcp-scanner** (Apache-2.0) join the AI Artifact
  Check: every string of four of its YARA rules that found nothing on the corpus's real
  agent texts or on valvur's own. Three new classes, `coercive-directive`,
  `exfiltration-directive` and `credential-harvesting`, rank with prompt injection, and
  each Finding names the pattern. Credited in `NOTICE`.
- **Repository hygiene** is reported, never ranked: no `SECURITY.md`, no Dependabot or
  Renovate configuration, and workflows with no top-level `permissions:` appear in a
  Hygiene section and `run.json`, and never change the Status.
- **Local agent configuration that would leak** is a medium Finding
  (`valvur.ai-artifact.local-config-exposed`): `.mcp.json`, `.claude/settings.local.json`,
  `.kiro/settings/mcp.json` and their peers, when git does not ignore them and they hold
  a home directory or a credential-shaped value. A value is never quoted.

The agent surface (R6):

- **`scan` returns the result.** One call blocks until the scan settles, sending progress
  notifications on the way, and answers reply schema 2. A client that lets go and calls
  again, or calls `scan_status`, is attached to the same scan. Measured first: Claude Code
  keeps a 150-second call's result (ADR-0024).
- **Reply schema 2**: the fields come first and the text is rendered from them. It
  carries `state`, `verdict`, `reason`, `complete`, `scope`, `counts`, `groups`, what did
  not run, `next`, `error.kind`, and `report`, the `SUMMARY.md` text. It stays under
  Claude Code's 25,000-token limit whatever the repository holds.
- **Inputs from the client**: the workspace defaults to `CLAUDE_PROJECT_DIR` or the first
  of the client's roots, and one outside the roots is refused. Every schema is closed.
  Every bad input fails at the call, in one sentence and with its kind.
- **One `findings` tool** filters by fingerprint, group, rule and path and says when it
  clamped. **The MCP tools `list_findings` and `explain_finding` are removed**: each cost
  an agent a turn to load before it found `findings`. A client that allowed them by
  name should allow `findings`.
- **Eight CLI commands**: `findings` absorbs `explain`; `doctor` shows the cache;
  `update --prune` and `--clear` absorb `cache`; `init` prints a starter and the client
  blocks and writes nothing. The old names still work and say what replaced them. A
  parity test holds every MCP tool to its CLI command.
- **Fresh data without a terminal** (ADR-0025): a scan refreshes a stale database, index
  or OSV database as it fetches absent ones, announced and recorded. `fetch = "never"`
  turns every fetch off. A new `update` tool fetches on request and says what it
  fetched.
- **Two settings files**: machine settings live in `~/.config/valvur/config.toml`, with
  variables as overrides. `VALVUR_JOBS`, `VALVUR_CONTAINER_NETWORK` and
  `VALVUR_SELINUX_RELABEL` are retired to the file; they still work through 1.x and
  say so. `doctor` prints what is in effect and where it came from.
- **A JSON Schema for `.security-scan.toml`**, and `doctor` names the first invalid key.
  `[scan] scope = "tree"`, decided in ADR-0021, now works.
- `doctor` says when the server a session talks to is not the one the configuration
  names; the reply and the handshake say the results folder ignores itself.

The documents, as built (R7):

- **The README says what exists.** Every time, size or count it cites is a figure the
  acceptance set recorded or a limit in the code, and a test holds it there; its Scanner
  table is the image's, and its client block is the one `doctor` reads. A first scan
  from an empty cache measured 59 s on a Mac, the image already local.
- **The client block keeps each note's case**: it told Kiro's users to enable
  `kiroagent.configuremcp`, a key that does not exist.
- **The `full` Profile is described by what it adds**, on the CLI and the `scan` tool:
  questions to OSV.dev, the registries and FIRST, not Scanners. OSV-Scanner and the
  dependency-reality Check run on `offline` too.
- `doctor`'s fetch sizes are the measured 123 MB and 36 MB.
- **`scripts/verify-mirror.py` permits OSV's mirror**, and reads every mirror from the
  settings file as well as the environment; an honest air-gapped setup had failed its
  own proof. `docs/AIR-GAPPED.md` names the four things a scan fetches.
- **`doctor` says it removes the containers of ended scans**, as it has since R3.6, and
  declares `readOnlyHint: false`; it had said it changes nothing. Its image line names
  `valvur update --prune` in place of the deprecated `valvur cache --prune`.
- `EVALUATING.md`, `design.md`, `PROTOCOL.md` and the requirements say what was built.
  The closed reviews, gates and phases move to `docs/history/`, and no Markdown link in
  the repository is broken.

## [0.7.0] — 2026-09-28

The rebuilt engine (Phase R3, ADR-0021 and ADR-0022). A scan decides once what it
reads, copies exactly that into one container, and runs every Scanner there; the
source tree is never mounted. The `0.x` series allows a minor to break things, and
this one does: the shim/image protocol is 2, so a `0.7.0` shim refuses a `0.6.0`
image and names the fix, and `run.json` and the MCP structured reply rename or drop
the fields the old exclusion machinery owned.

- **One Scan Container per network boundary** (R3.3 to R3.5, R3.8). `offline`
  starts one container with no network; `full` adds a second for OSV-Scanner and
  the dependency check's registry questions, and Trivy never runs in it. The File
  Set arrives on stdin, into memory up to 512 MB, and a Snapshot that arrives short
  refuses the scan. The engine runs every tool at once, each in its own process
  group; `--jobs` and `VALVUR_JOBS` bound how many.
- **The File Set is the only exclusion** (R3.2, R3.9; ADR-0021). In a repository a
  scan reads the files git would publish, plus ignored `.env*` files and agent
  configuration; in a plain folder, everything but dependency caches, each named.
  `[scan] exclude` applies once, root-relative. Gone: the per-tool skip flags, the
  built-in vendored list, the generated Gitleaks config (Gitleaks reads the
  project's own `.gitleaks.toml`), and `[scan] honour_gitignore` and `include`.
  `run.json` carries the File Set's manifest as `scope` and everything it left out,
  with the reason, as `not_read`; `excluded_builtin`, `excluded_vendored` and
  `excluded_by_gitignore` are gone, and the MCP reply's `excluded_builtin` is now
  `not_read`.
- **Secrets in git history** (R3.7). In a repository, what every commit on every
  ref added is read for secrets, the newest 5,000 commits or 200 MB, and a hit is
  reported at its path with the commit that added it (a new `commit` field on
  findings). The Summary names the bound when it stops the read; `[scan] history =
  false` turns it off.
- **One deadline and one kill** (R3.5). At the budget the engine stops what runs and
  names each cut, and what never started; twenty seconds later the host stops the
  engine. `scan_cancel` sends one kill and says CANCELLED only once the runtime no
  longer lists the container.
- **Nothing outlives its owner** (R3.6). Every container carries its owner's PID,
  host and the scan's generation as labels. A scan start and `doctor` remove
  containers whose owner has ended; the MCP server kills its own by label on the way
  out, and exits when its parent dies though stdin stays open. A busy workspace names
  the process holding it.
- **SELinux no longer stops a first run** (R3.9). The source is never mounted, so
  its label does not matter, and `VALVUR_SELINUX_RELABEL` does nothing; valvur labels
  its own mounts, the Scan Container's included.
- **A ceiling per scan** (D4). Each Scan Container gets 3 GiB, or three quarters of
  the runtime's memory when that is less.
- **Protocol 2** (R3.9). `org.valvur.protocol` is 2; `docs/PROTOCOL.md` describes
  the engine, its plan and manifest, and the process.

## [0.6.0] — 2026-09-27

A safety release, in place of the `1.0.0` prepared the same day and never tagged.
That day the owner accepted a first-principles review
(`docs/REVIEW-2026-09-27.md`): the report's contract is sound, and the engine is
the wrong shape for a stability claim — one container per Scanner scheduled by host
threads, the live working tree bind-mounted with excludes in six dialects, and a
start-and-poll MCP surface. `1.0.0` waits for the rebuild (`tasks.md`, Phases R2 to
R8). This release fixes what `0.5.0` users can be misled by today, each fix
test-first (Phase R1), and carries the two changes the `1.0.0` preparation already
held. The MCP schema changes are additive, so the number is a minor.

- **A cancel stops the queue** (R1.1; the second gate's C1). At two Scanners at a
  time, `scan_cancel` stopped the running ones and the queue launched the rest:
  measured on this tree, two or three containers started after the client had gone.
  A queued Scanner now checks the cancel before it launches, and `CANCELLED` is
  reported only once the runtime lists none of the scan's containers.
- **A workspace must exist** (R1.2; C2). A relative path used to resolve against
  the server's directory and create `relative/path/.security-scan/` inside the
  project. Every MCP tool and CLI command now refuses a missing path or a file in one
  sentence and creates nothing; a relative path resolves against Claude Code's
  `CLAUDE_PROJECT_DIR` or is refused.
- **An exclude means the same to every Scanner** (R1.3). `exclude = ["archive"]`
  also hid `src/archive/` from Opengrep, Checkov and OSV-Scanner. Measured inside the
  image, each tool now gets a root-anchored form, and OSV-Scanner, which has none,
  is filtered afterwards.
- **Directories no Scanner read are named** (R1.4). The built-in list skips `build`,
  `out`, `dist`, `vendor` and more at any depth; a planted flaw in `mypkg/build/` went
  unread and unmentioned. `run.json`, `SUMMARY.md`, the CLI and `scan_status` now
  name each skipped directory and how many files it held.
- **Input errors fail at the call** (R1.5; C3, C4). A bad `profile`, `budget_s`,
  `limit` or fingerprint is refused synchronously in a plain sentence, and never
  starts a job. `doctor_may_help` is true only for a failed precondition; a busy
  workspace says to wait.
- **Trivy never reports to its vendor** (R1.6). With a network, Trivy sends anonymous
  usage data unless told not to. No Trivy call of ours had a network; every call now
  carries `--disable-telemetry` and `--skip-version-check` regardless.
- **The README claims only what the secrets step reads** (R1.7; the owner's C10).
  Gitleaks reads the files scanned, not git history; the table said otherwise.
- **Every status reply's advice is a field** (29.2.4). Claude Code hands the
  model a structured reply's JSON and not its text, so `scan_status`'s one
  instruction while a scan runs — *call again; do not report a result yet* —
  never arrived, and the model built its own wait. Now the `job` object of the
  structured reply carries `next` in every state (and, while running,
  `waited_s`, `completed`, `now`, `workspace` and `finished_scanners`), and a
  budget refusal's cause and levers are a `budget` field beside `error`. The
  text is unchanged.
- **A finding whose Scanner did not run is not fixed** (29.0.5). Found by the
  agent-driven pass: a scan with a 30 s budget cut seven of eight Scanners and
  reported the eight previous findings as *fixed*, then rewrote `state.json` so
  the next complete run would have called them *regressed*. Now `state.json`
  records which Scanner reported each finding, a previous finding absent now is
  *fixed* only if that Scanner ran this time, and otherwise it is **not
  re-checked** — carried in the state, counted as `not_rechecked` in `run.json`
  and the `scan_status` reply, named in `SUMMARY.md` with the Scanner that did
  not run. A state written before this reads as *unknown*: carried on an
  incomplete run, fixed on a complete one.

**Also in this release, from Phase R0** (the pre-flight for the rebuild):

- **Decided:** ADR-0021 (the File Set is the git view, history included), ADR-0022 (one
  Scan Container per Profile boundary, fed a Snapshot; protocol 2), ADR-0023 (the Scanner
  set, by rule), ADR-0024 (`scan` returns the result), ADR-0025 (fresh data without a
  terminal). F1.1, F1.6 and F10.8 amended. Nothing a user runs has changed yet.
- **Fixed:** the source distribution no longer picks up a local agent's `.claude/`
  folder.
- **For contributors:** `scripts/build_status.py` names the build's current phase, branch
  and next task, and whether another executor is alive.

## [0.5.0] — 2026-09-26

What the first usability gate found, fixed the same day. A Claude Code agent
given the README scanned a real working tree — 312 tracked files, 107,544 on
disk — and its first `scan` failed at the 300 s budget with every Scanner
killed, the failure pointing at `doctor`, which said *ready*; thirty minutes
to a first finding, and containers left running. Nine findings, each measured
against the tree before it became a task, thirteen tasks in one unattended
flow: excludes reach every Scanner before it reads (that tree: complete in
88 s on the CLI, 119 s over MCP with the fetches inside, against a failure at
300 s), a Scanner past its timeout is stopped, a budget cut names its cause
and the three levers, `scan_status` says what is running, a scan counts what
it will read and names the directory to exclude before it starts, the fleet's
width follows the runtime's memory, every agent's client has its file and its
snippet in one table that `doctor` reads too, the README's status line is
checked daily against PyPI and GHCR, and every evidence an MCP reply carries
is fenced. Also Checkov 3.3.19 and the base images with their tags beside
their digests, so Dependabot follows the right lines.

- **Every evidence an MCP reply carries is fenced.** `SUMMARY.md`'s machine
  block tells an agent that text inside the `[UNTRUSTED CONTENT …]` markers is
  data quoted from the repository; `explain_finding` and `list_findings` fenced
  only evidence that read as an instruction, so a plain quoted line reached the
  agent's context bare. Fenced always now, once, in both the text and the
  structured reply (29.3.3).
- **Sizes and the KEV line say which.** `doctor` and the README said 118 MB and
  34 MB (what is fetched) while `valvur cache` said 1.45 GB and 123 MB (what is
  on disk), and `valvur cache` said *kev: absent* while `doctor` said *bundled
  snapshot from the image* — both true, read as a contradiction at the first
  gate. Every surface now says both numbers with their names, from one table
  (*118 MB to fetch, about 1.4 GB on disk*), and the KEV row reads the same in
  both places: absent means the image's bundled snapshot is in use (29.3.2).
- **The README cannot call a version published before it is.** Its status
  line is bumped before the tag and the release brake can be held for days; at
  the first gate it read *0.4.0 — published and installable* while PyPI served
  0.3.0. Two wordings now — *release in progress* until the release run has
  promoted, *published and installable* after, the closing PR flips it — a
  test refuses *published* without the tag, and a daily `published` workflow
  asks PyPI and GHCR whether the wording is true either way, opening the one
  issue a scheduled failure gets when it is not (29.3.1).
- **`valvur doctor` knows every client, and prints any client's snippet.** Its
  MCP check read Claude Code's and Kiro's files; it now reads every file in the
  client table — eleven clients, JSON in three shapes, TOML, YAML — says which
  names valvur, which is switched off, and whether the program a server names
  is on `PATH`; `valvur doctor --client codex` prints that client's file and
  snippet from the same table the README renders from. Measured with Claude
  Code's own CLI: a malformed `.mcp.json` is reported with its path, but a
  server whose command is not on `PATH` shows only *pending approval* until
  the project server is approved — `doctor` says it first (29.2.2).
- **Add it to your agent: every client, its file, its shape.** The README gave
  one JSON block and named no file, and the first gate's participant found
  `.mcp.json` from `doctor`'s output. One table now renders the README's
  client-by-client section — Claude Code, Kiro, Codex, Cursor, VS Code,
  Windsurf, Cline, Roo Code, Continue, Gemini CLI, Zed — with the file each
  reads, the snippet in its own shape (`mcpServers`, `servers`,
  `context_servers`, TOML, YAML), what happens after the paste, and whether the
  handshake was measured here or is the shape the client documents, dated. A
  transcript per published protocol version, recorded through the real server,
  pins what any client speaking that version gets back (29.2.1).
- **Checkov 3.3.19**, hash-locked as before (97 packages, 1,868 hashes) — the
  bump Dependabot proposed twice (#106, #107) without the adapter's version,
  the test fixtures and the protocol table that go with it; its startup floor
  re-measured on the same tree as 28.2.1 (29.4.2).
- **Every base image names its tag beside its digest.** `FROM python@sha256:…`
  pinned the bytes and told Dependabot nothing about which line to follow, so
  it followed `latest`: on 2026-09-26 it proposed a Debian `python` (the build
  failed at `apk`) and a newer `syft` than the adapter reports. Now
  `python:3.12-alpine3.22@sha256:…`, `gitleaks:v8.30.1@…`, `trivy:0.74.0@…`,
  `osv-scanner:v2.6.0@…` and `syft:v1.51.1@…` — every digest measured to be
  that tag's — so a bump is a refresh of the tag we mean, and a test refuses a
  digest with no tag beside it (29.4.1).
- **The fleet's width follows the runtime's memory.** Eight containers in a
  default Docker Desktop VM contend: measured on a 3.8 GiB VM on the synthetic
  gate tree, eight at once 23.6 s, four 22.0 s, two 20.3 s, and at two every
  Scanner two to five times faster alone. Below 6 GiB of runtime memory a scan
  now runs two Scanners at a time unless `--jobs` or `VALVUR_JOBS` says
  otherwise; the first status line says the width, and `valvur doctor` says
  the runtime's memory and CPUs and what the default here will be. The
  README's Docker Desktop advice moved from Platforms into the first-run
  section (29.1.3).
- **A scan counts what it will read before it starts.** One pruned walk
  before the fleet — 0.02 s on the gate's 107,544-file tree with its exclude,
  0.69 s without — puts the count and the three largest directories on the
  first status line and in `run.json` (`workspace`), and past 20,000 files
  names the directory and the one `[scan] exclude` line that would drop it,
  *before* the budget is spent rather than after. The budget's refusal carries
  the count, and `valvur doctor` has a `workspace` check that says the same
  for the directory it is run in (29.1.2).
- **`scan_status` says what is running, and for how long.** At the first
  usability gate sixteen polls over 290 s answered only *Completed so far:
  image pulled, database fetched, index fetched*, because no Scanner had
  finished — nothing to tell a running scan from a hung one. The fleet now
  announces its size and each Scanner's start, and the reply reads *Now:
  gitleaks 120s, checkov 120s running — 3 of 8 finished: syft: ok (4.1s), …*,
  with the same as fields (`running`, `finished`, `fleet`) beside the text;
  the CLI prints the same lines (29.0.4).
- **A budget cut is its own message, and a failure says its cause.** At the
  first usability gate the 300 s default budget cut every Scanner and the
  reply read *every scanner failed — run doctor*, and `doctor` said *ready*.
  Now that refusal says what ran and for how long, what never started, and the
  three levers — `[scan] exclude`, `budget_s` (`--budget`), `VALVUR_JOBS`
  (`--jobs`) — and `scan_status` names `doctor` only when a precondition could
  be the cause; `SUMMARY.md` puts the same levers beside a partial cut. Each
  failed Scanner's record now says the cause valvur knows: cut by the budget,
  timed out and stopped, or *killed by the runtime — the container's memory
  ceiling (2g) or the VM's* for an exit 137 valvur did not send — with the
  command line in `run.json` and out of the sentence. The README's first-run
  section names the levers (29.0.3).
- **A Scanner past its timeout is stopped, not abandoned.** The per-Scanner
  timeout killed the `docker run` client and left the container to the daemon:
  at the first usability gate a Gitleaks container ran 401 s past its 300 s
  timeout and a Checkov one was still at 92 % CPU 90 s after the server had
  exited. Now the container is stopped by name and waited for, and the record
  says *timed out after Ns and was stopped* with the last of its stderr — not
  the 1,500-character command line `str(TimeoutExpired)` used to leave there.
  `valvur scan` stops its fleet on SIGTERM as well as Ctrl-C, so a cancelled CI
  job leaves nothing running (29.0.2).
- **Excludes are skipped, not filtered.** The built-in list of vendored and
  generated directories and a project's `[scan] exclude` used to be applied to
  findings after every Scanner had walked the whole tree: at the first
  usability gate, on a 107,544-file working tree, Gitleaks spent 212 s
  producing 3,892 hits inside an excluded archive that were then dropped, and
  Checkov never finished. Now every Scanner is told what to skip before it
  reads — Trivy, Checkov, Syft, Opengrep and OSV-Scanner by their own flags,
  Gitleaks by a generated config beside its report, valvur's Checks by a
  pruned walk — each form measured inside the image. The finding filters stay,
  so a Scanner that ignored its flag could not leak an excluded path, and
  `SUMMARY.md` says the paths were excluded before the scan. Measured on the
  gate's tree with its two-line exclude: **complete in 88 s** on the same
  Mac, nothing dropped, Gitleaks 6 s against 212 s and the three Checks 8 s
  against 403 s. And an opt-in: `[scan] honour_gitignore = true` skips the
  directories `.gitignore` hides as well — except that `.env*` files and agent
  instruction files are always read, and a hidden directory holding one is
  scanned whole; `[scan] include` keeps a hidden path. Off unless asked, because
  a gitignored `.env` holds exactly what a scan is for; `run.json` and
  `SUMMARY.md` say what it hid (29.0.1).

## [0.4.0] — 2026-09-26

Three reviews of the `0.3.0` tree, six days, and every finding measured against
the tree before it became a task. The second review found what a release could
do wrong — a Scanner's unreadable report took the whole run down, a cancel could
be confirmed and dropped, the Results Folder could hold a mixed generation, and
PyPI was published before the artifact was validated — and all four are closed:
the release is now stage → validate → promote, and this tag is the first to take
that path for real. The third found the edges of the record: the daily index
tagged before it was verified, the release SBOM by a floating syft, an MCP server
that left its scans running, `readOnlyHint` on `scan`. The fourth found that
write access was release authority and that Checkov was the wall clock: the
signing identity is now one workflow and one ref, a `v*` tag needs a key in
`allowed_signers`, every container has a memory and PID ceiling, and Checkov
starts in a third of the time — **6–9 s against 16–19 s** for a scan of every
application repository in the corpus. Also here: the MCP handshake carries the
rules and the readers answer structured content, the image is reproducible,
Python 3.11 and 3.13 are tested, `NOTICE`, `valvur cache --prune`, `valvur
doctor --bundle`, `argv` in `run.json`. Fifty-one tasks between `v0.3.0` and
this tag; the entries below are the thirty-three a user can see.

- **An unknown profile is refused at the door.** `--profile bogus`, or a `scan`
  call naming one, was passed along as a string and failed three calls later
  with a `KeyError`; it is refused where it arrives, naming the two that exist.
  The retired names still resolve. Underneath, Profile, severity and finding
  status are typed (28.4.1); every artifact is byte-identical.
- **The image is reproducible.** Two builds of one commit are one image: the
  commit's timestamp on every file in every layer (`SOURCE_DATE_EPOCH`,
  `rewrite-timestamp`), and bytecode compiled in hash mode with a fixed seed.
  Anyone can rebuild the tree a release names and compare digests, rather than
  trust the signing identity alone; CI builds twice without cache on every
  change and fails unless the two are one (28.4.5).
- **Supportable.** `run.json` records each Scanner's command line (`argv`)
  beside its version and duration, so the raw output has its provenance;
  `VALVUR_DEBUG=1` echoes every container command to stderr as it runs; and
  `valvur doctor --bundle` writes the tarball to attach to an issue — the doctor
  report, the versions of everything involved, the last scan's `run.json` — and
  never source, raw output or findings, which a test holds it to (28.3.6).
- **`valvur cache --prune`.** Each shim version pulls its own image tag and
  nothing removed the one before; `valvur cache` could inventory and not clean.
  `--prune` removes the published image's local tags that are not this shim's
  version and index files the index's metadata no longer names, listing each
  first — never the database, never this shim's image, never any other
  repository's images — and `valvur doctor` names what is superseded (28.3.7).
- **The code-scanning upload leaves accepted risks out** (`valvur-action`
  v0.2). GitHub does not read SARIF `suppressions` — measured: five suppressed
  results uploaded on every push for thirteen days, five open alerts, none ever
  dismissed — so a risk `.security-scan.toml` had recorded a decision about sat
  in the Security tab as an open alert for as long as the decision stood. The
  action now uploads `results.sarif` without its suppressed results; the file on
  disk keeps every one of them (28.3.3).
- **`NOTICE`.** The attribution the redistributed tools' licences ask for, at the
  root and at `/usr/share/doc/valvur/NOTICE` in the image: each Scanner with its
  licence and upstream, the base, the bundled data (28.3.5).
- **Tested on Python 3.11 and 3.13** as well as 3.12, which is what
  `requires-python = ">=3.11"` had claimed without evidence (28.3.4).
- **The MCP handshake carries the rules, and the two readers answer structured
  content.** `initialize` now returns `instructions` — the five rules `SUMMARY.md`
  opens with, from the same constant — so an agent has them before its first call
  rather than only if a human pasted the README's snippet into `CLAUDE.md`.
  `scan_status` and `list_findings` declare an `outputSchema` and answer
  `structuredContent` beside their text: the verdict, the counts, the Scanners
  and the next moves as fields, each shown Finding as an object, neutralised like
  the text. The text is unchanged; both snapshots are committed (28.2.2).
- **Checkov starts in a third of the time.** Most of its fixed startup — the
  scan's wall clock on every repository with a workflow file, which is all of
  them — was the image's doing, not Checkov's: its update checker asked PyPI at
  every start, because the variable set to stop it was one Checkov never reads,
  and waited five seconds for DNS to fail with no network; and every start
  compiled its 3,900 modules from source, because the image deleted the bytecode.
  The check is off by the variable Checkov reads and the bytecode is in the image
  (22 MB more to pull, once): 10.2–10.7 s → 3.0–3.3 s on a workflow-only tree,
  measured as the runner runs it (28.2.1).
- **The three refactors, reviewed.** An adversarial pass over the moves that
  produced `summary.py`, the typed pipeline result and the ecosystem registry —
  twenty-one findings, each measured — and what the goldens could not see, fixed:
  the verdict's staleness doubts now use the same two predicates `run.json`'s
  `stale` flags use rather than a copy; `run.json` is rendered by `provenance`,
  not by the writer; the KEV / ransomware / EPSS badge is one decision for
  `SUMMARY.md` and the CLI/MCP reply, which had drifted; the pipeline's result is
  its own copy rather than a view of the mutable bag the stages write to; a
  Workspace's own packages are named by the ecosystem entry (`defines`) rather
  than by a second table an added ecosystem would have missed — and been reported
  as hallucinating its own code for. The summary goldens are now rendered at real
  ranks. No document a user reads changed (28.1.1).
- **A first run's fetches are in the record.** A first scan pulls the image, the
  vulnerability database and the name index before any Scanner runs; that was
  announced live and absent from `run.json`, which said `network.used: false` and
  `what_left_the_machine: nothing` — true of the workspace, silent about the
  three hosts reached. `run.json` (`network.fetched`), `findings.json` and
  `SUMMARY.md` now list each fetch: what, from where, how large, how long, and
  whether the index's signature verified. Empty, not absent, when nothing was
  fetched (28.0.4).
- **The signature you are told to verify names one workflow and one ref.** The
  identity in every verify command was the repository alone, which a signature
  from any workflow on any branch satisfies. The image's is now the release
  workflow on a version tag and the index's the index workflow on `main`; the
  pipeline verifies its own image against its exact identity. A release tag must
  now be signed by a known key and sit on `main`, and only the repository's
  admins can create one (28.0.2).
- **Every Scanner's container has a ceiling.** Until now a container ran with a
  read-only root, no capabilities and no network — and could still take every
  byte of memory the host had: a pathological pattern for Opengrep, a
  multi-gigabyte lockfile for Trivy. Each is now launched under `--memory=2g`
  with no swap, a 512-PID limit and `no-new-privileges`; a container past the
  ceiling is killed and reported as a failed Scanner rather than the host
  swapping while the budget counts down. Rootless Podman on a cgroup v1 host
  cannot take a memory limit and keeps the other two; `doctor` says so
  (28.0.3, F3).
- **One place to add an ecosystem.** What valvur knows about Python, npm, Ruby,
  PHP, Rust, the JVM and Go was spread over three modules that had to be edited
  together — which files to read, which index answers existence, and a chain of
  per-ecosystem branches for the registry's name and the name form. It is one
  registry entry each now, with the parsers beside it (the URL each registry
  answers at, and how it dates a first publication, stay in the Check as the
  transport they are); the dependency-reality
  Check is 1,206 lines lighter by half and no longer imports the index module
  that imported it back. No behaviour changed, and five goldens taken before the
  move say so (27.3.2).
- **A scheduled workflow's failure is a tracked thing.** The daily name-index
  build and the weekly corpus run are the work nobody is watching, and GitHub
  mails their failures to one person and does nothing else. Each now opens an
  issue — reusing the open one, so a week of failures is one problem — with the
  run link, what the failure costs a user, and the recovery (27.2.7).
- **The source distribution ships an allowlist.** `0.3.0`'s sdist carried six
  files of an external review's output, and a one-file `valvur/` directory holding
  the wheel's generated build hash — both because the packaging config named what
  to *exclude* and nothing named what the archive should contain. The review's
  artefacts moved under `docs/`, the build hook runs for the wheel only, and a
  test now holds the sdist's top level to a list in both directions: something new
  at the root fails, and so does something missing (27.2.3).
- **The MCP tool annotations say what each tool does.** All six declared
  `readOnlyHint: true`, `scan` included — which writes the Results Folder, pulls an
  image and starts containers, while `scan_cancel` kills them. MCP's hint means
  "does not modify its environment", which is a narrower claim than valvur's: your
  *source* is untouched either way. The four readers still declare `true`; `scan`
  and `scan_cancel` declare `false`, so a client that asks before running them is
  right to. Nothing valvur exposes is destructive, and a test over the registry
  says so (27.1.2, F9.2).
- **An index pulled without cosign is verified once cosign is installed.**
  `valvur update` skips everything when the index on disk is already the published
  build — and that skip happened before the signature was looked at, so an index
  first pulled on a machine without cosign kept *"not verified: cosign is not
  installed"* until a newer index was published: a trust state the user could not
  improve by installing the tool the message named. The next `update` now verifies
  the recorded digest and keeps the new verdict, fetching nothing (27.1.3).
- **The MCP server stops the scans it started.** When the client went away —
  stdin closed, Ctrl-C, a broken pipe, or a SIGTERM — the server returned and its
  scan jobs died with it, but the containers those jobs had launched belong to the
  container runtime and kept running with nobody to read their result. Now every
  way out cancels each active scan the way `scan_cancel` does, waits briefly for it
  to settle and sweeps up anything left; measured over stdio against a real image,
  the containers are gone 0.3s after the client disconnects, where before they ran
  to completion (27.1.1, F1.11).
- **The daily name index is tagged only after it is verified.** `index.yml` used
  to write the day's tag and `latest` first and verify afterwards, so a build
  that failed its own round trip had already moved `latest`. Now the index is
  pushed under a `candidate` tag, signed, pulled back through the shim's own
  client — which must resolve the very digest that was pushed — and only then
  tagged with the date and `latest`; a red run leaves `latest` where it was.
  Nothing is pushed, signed or tagged from a branch. The order the release
  pipeline adopted in 26.1.1 (ADR-0020), applied to the index (27.0.1).
- **The release SBOM is one per architecture, made by the pinned syft.** The
  image ships for amd64 and arm64 and its published SBOM described amd64 only,
  generated by a syft named by tag — the one floating pointer in a pipeline
  where every action is a SHA and every base image a digest. Now the release
  attaches four files (CycloneDX and SPDX for each architecture), each checked
  to describe the child it names, generated by the syft the Dockerfile pins by
  digest, read from the Dockerfile so there is one pin (27.0.2, F10.4).
- **The generation id is on every surface.** `SUMMARY.md`'s machine block,
  `scan_status`'s DONE line and `valvur gate`'s count line name the run's
  `generation`, so an agent that reads the summary and then `findings.json` can
  tell they are the same run (26.4.2). Over MCP a job's state is an enum with a
  fixed transition table; the words it prints are unchanged (26.4.1).
- **The shim/image protocol is written down and versioned (F1.9).**
  `docs/PROTOCOL.md` is the contract — paths, binaries, the Checks' entry point,
  labels, the process — and the image carries it as one label,
  `org.valvur.protocol`. Compatibility is now decided by that label: a shim and
  an image that speak the same protocol run together whatever their versions
  say (a different tree is still reported, never refused), and a different
  protocol is the one thing refused, with both sides named. Images from `0.3.0`
  and earlier carry no label and are judged by the version rule as before
  (26.3.1).
- **A Check that fails inside the Checks' batch is a failed Check (F2.5).** Since
  the three Checks began sharing one container (0.3.0), a Check that raised
  inside it was recorded ok with zero findings and its error dropped — the batch
  handed the fleet an empty report with a non-zero exit, which is what a Scanner
  that found nothing looks like. Now it is a failure with the Check's own error
  as the reason, at the top of `SUMMARY.md` like any other. Found by 26.2.1.
- **Gitleaks runs in the same container as every other Scanner.** Its container
  had been built from its own flag list — no scratch tmpfs, no cache mounts and,
  on an SELinux-enforcing host, no label on its results mount. Unified (26.2.1).
- **The release pipeline runs the arm64 image, and verifies the provenance it
  makes.** The artifact job and CI's published-image job each run on both
  architectures natively; the pipeline verifies the image's signature and its
  SLSA provenance on each, and each distribution's attestation read back from
  PyPI after upload. The private-repository branches both workflows carried
  since before 2026-09-13 are gone (26.1.2, 26.1.3).
- **A release is validated before it is promoted.** `release.yml` now runs
  stage → validate → promote: the image is pushed under a candidate tag, signed
  and attested; the wheel and that digest are tested together; and only then is
  the digest re-tagged as the version and `latest`, the wheel uploaded to PyPI and
  the GitHub release created. Until now PyPI and `latest` moved first and the
  validation could only turn the run red afterwards. A failed validation leaves a
  candidate tag and nothing a user can install; the version number is not burned.
  Rehearsed end to end (26.1.1).
- **The Results Folder is one generation (F7.4).** Every document is written
  whole beside its name and renamed into place in one loop, `run.json` last, so
  a file is never partial; `findings.json`, `run.json`, `state.json` and
  `results.sarif` (as `automationDetails.guid`) carry one `generation` per scan,
  so files from two runs side by side are detectable rather than silent; and an
  `sbom.cdx.json` from a previous run no longer survives a run in which Syft did
  not produce one. Additive to `findings.json`'s schema 1 (26.0.3).
- **`scan_cancel` cannot be confirmed and dropped (F1.11).** Two races over MCP:
  a cancel that landed before the job's runner existed was acknowledged and then
  ignored — the scan ran to completion and reported DONE — and a second `scan`
  while the first was still stopping replaced it, so its CANCELLED was never
  reported. Now the cancel is honoured the moment the runner exists, a `scan`
  during `cancelling` is refused with *"still stopping — poll `scan_status`"*,
  and a cancel during a first run's fetches stops before the next fetch rather
  than after all of them. The reply says *"no container had started; the scan
  stops at its next step"* when that is what happened (26.0.2).
- **A report the adapter cannot read is one failed Scanner (F2.5).** A Scanner
  that exited 0 with a truncated or reshaped report — a container killed
  mid-write, a format change — raised out of the whole run: over MCP a FAILED job,
  on the CLI a traceback, the other Scanners' results thrown away, nothing
  written. Now that Scanner is recorded *report unreadable: <exception>*, named
  at the top of `SUMMARY.md` and on the MCP DONE line, its raw text kept under
  `raw/`, and the run continues incomplete like any other failure. Found by the
  second external review (26.0.1).
- **`0.1.0rc1` is yanked on PyPI** (2026-09-20), with the reason *"looks for a
  local development image; use 0.3.0"*. It was the release whose shim looked for a
  local `valvur:dev` image and could never have worked for anyone (22.G.1, fixed
  in `0.2.0`); a resolver no longer chooses it, and anyone pinning it exactly sees
  the reason.
- **`MaverickHQ/valvur-action` is tagged.** `v0.1`, and `v0` following it, on
  2026-09-20 — on a commit whose own self-test installs the `version` default,
  `0.3.0`, from PyPI, so the README's `uses: MaverickHQ/valvur-action@v0` resolves
  to something proven. This repository's self-scan pins the tagged commit by SHA
  and keeps `version: ""`, the shim from the tree under test.
- **Every workflow names its runner image.** `ubuntu-24.04`, not `ubuntu-latest`,
  which GitHub moves to 26.04 over a month from 2026-10-19: the runner was the one
  input under the build still floating while every action is a SHA and every base
  image a digest, and N1.1's and N1.4's numbers name it as the machine class they
  were measured on. A test refuses a floating label; the move to 26.04 is a diff
  that re-measures them. The action's own self-test runs on both images.

## [0.3.0] — 2026-09-20

What a stranger's first ten minutes meet, fixed before a stranger measures them.
An audit of the requirements against `0.2.0` the morning it shipped (Phase 24)
found the primary path's first `scan` finishing incomplete; this release makes a
first `scan` fetch what is absent and say so, adds `valvur doctor`, a scan budget,
`scan_cancel`, `valvur gate`, per-Scanner timing, a hash-locked Checkov in its own
venv, one bake file with native arm64 builds, a shim that carries the tree hash it
was built beside, the AI Artifact Check over the primary client's own files and
over hooks, and a release pipeline that tests the artifact rather than the tree.
Twenty-three tasks between `v0.2.0` and this tag, every one measured against a real
image, a real runner or the public corpus — which grew to thirteen repositories and
found two of the defects below on its own.

### Added

- **The AI Artifact Check reads the primary client's own files, and hooks.**
  `.kiro/steering/*.md`, `.kiro/settings/mcp.json` (`autoApprove`, mutable refs)
  and `.kiro/hooks/` join the list — a Kiro workspace was scanned by the Check that
  exists for it and could not have seen a poisoned steering file — with the clients
  the Check did not know: `.clinerules` (file or directory), `.roo/` (`alwaysAllow`
  in its `mcp.json`), `.continue/`, `.windsurf/`, `.roomodes`, `.aider.conf.yml`
  (`yes-always: true` is a permission bypass). And a new rule at high,
  `valvur.ai-artifact.hook-runs-command`: a committed hook that runs a shell command
  on an event — a Kiro hook of action type `command` (both hook formats), a Claude
  Code `type: command` handler in `.claude/settings.json`, aider's `lint-cmd` or
  `test-cmd` — makes every agent that opens the repository execute it unprompted,
  and is reported with the command as fenced evidence. `.kiro/specs/` is
  deliberately not read: the project's own documents, and this repository's own
  spec contains the phrase the injection rule matches (task 23.5.1; F3.6 amended).
- **OSV-Scanner 2.2.4 → 2.6.0**, by Dependabot's digest bump, completed: the
  version the shim reports, the golden fixture recaptured from the new image, and
  `--output-file` in place of the `--output` 2.6.0 deprecates. Two behaviour
  changes measured on the fixture and handled: 2.6.0 reads `package-lock.json`
  (2.2.4 reported nothing for it), and its findings land on Trivy's identities and
  merge; and it reports `requirements.txt` twice — the lockfile extractor's block
  and a second of `source.type: unknown` with PEP 440-normalised versions, `pyyaml
  5.1` beside `pyyaml 5.1.0` — so the adapter drops the `unknown` block where a
  typed one covers the same path, and keeps it where nothing else read the file.
  On smolagents' unpinned requirements 2.6.0 still evaluates the lower bounds: 97
  advisories dropped by 25.3, where 2.2.4's double read gave 193.
- **Unpinned requirements are not a check.** Found by the corpus on its thirteenth
  repository: a 39-line `requirements.txt` with no pins read as *checked* on
  `offline` — Trivy reads `==` lines and nothing else, and correctly reported
  nothing for a range — while on `full` OSV-Scanner evaluated every range at its
  lower bound and reported 193 advisories (110 after merging) against versions
  nothing installs. Now a requirements file counts only for its pinned lines: with
  no lockfile beside it, a file of ranges is the lockfile coverage note
  (`valvur.dependency.vulnerabilities-unchecked`, naming the file and how many of
  its lines are ranges; a mixed file is *partly* checked and says so) and the run
  is `inconclusive`; and OSV-Scanner's lower-bound advisories are dropped before
  merging, counted in `run.json` (`excluded_unpinned`) and `SUMMARY.md`, never shown
  as the project's. Options, comments, editable and direct references are neither
  pinned nor ranges (task 25.3).
- **The release pipeline tests the artifact, not the tree.** A final `artifact`
  job in `release.yml` installs the wheel from `dist/` into a clean environment
  with the source tree off the path — and proves it: `valvur._build` exists only
  in a built wheel — pulls the image by the digest the release job signed,
  verifies the signature, checks the pair's version label and build digest against
  each other, and runs the Phase 11 constraint suite, the whole e2e suite and the
  self-scan gate through that wheel and that image (task 12b.2, N2.5). The
  `verify` job still runs the same suite against the tree before anything is
  pushed; this is the other half, on what a user gets, rehearsed before every tag.
- **npm adoption on `full`: new AND unadopted is the slopsquat signal.** F3.3 asks
  for *first published recently and low adoption*; the adoption half was stated
  impossible because PyPI publishes no download counts without a third party. npm
  does — `api.npmjs.org/downloads/point/last-month/` is public and unauthenticated —
  so on `full` a name the registry has already dated under 90 days is asked for its
  last-month downloads (only those names; nothing new leaves the machine), and
  under 1,000 is reported at **high** with both numbers in the title; new but
  adopted at low; the API unreachable keeps the age-only finding at medium. PyPI,
  RubyGems, Packagist and crates.io stay age only and the evidence says why.
  `run.json`'s *what left the machine* now names api.npmjs.org — and, found on the
  way, RubyGems, Packagist and crates.io, which it had not named since their
  registries joined the age check in 23.2.2–3; `valvur doctor --network` probes
  api.npmjs.org with the rest (task 23.5.4).
- **The LLM-output-to-sink rules know six SDK families, and the corpus knows a
  repository that executes model output.** Sources for Anthropic, OpenAI (chat
  completions, the Responses API, the pre-1.0 module), Gemini, LangChain
  `invoke`/`predict`, litellm and ollama, anchored once for the three Python rules;
  sinks widened to the INFO inventory's (`yaml.load` without a safe loader,
  `pickle.loads`, `executemany`, `sqlalchemy.text`; `outerHTML`,
  `insertAdjacentHTML`, `document.write`). `valvur.llm.output-to-sql` is now a
  taint rule like the other three; the string-built-SQL pattern it used to be is the
  INFO inventory entry `valvur.python.string-built-sql`. The `innerHTML` rule had no
  fixture and had never fired anywhere; fifteen planted flows now fire across the
  fixture's `llm_app.py` and a new `chat.js`, and one planted shape — a helper that
  returns the model's text — is asserted *not* to fire, because Opengrep's taint
  tracking is intra-procedural. Measured on two real projects that execute model
  output, smolagents and pandas-ai: both route it across a class boundary, neither
  flow is reported, both `exec` sites are named by the inventory. smolagents joins
  the corpus as its thirteenth repository so that limit is measured weekly; the
  README says the inventory is what fires on real code (task 23.5.3).
- **The MCP `tools/list` reply is a committed snapshot.**
  `tests/fixtures/mcp/tools-list.json` is the JSON both clients see — every tool's
  name, description, input schema and read-only annotations — taken through the
  real server over stdio, and a test fails on any change until the file is
  regenerated deliberately (`UPDATE_MCP_SNAPSHOT=1`). The rc offered a `standard`
  Profile in that schema and nothing showed the rename until an agent chose it;
  now a schema change is a diff in review (task 23.5.2).
- **`valvur doctor`, and a `doctor` MCP tool.** Every precondition a first run has
  failed on for real, checked before a scan and named with the fix: the interpreter
  can verify TLS (python.org's macOS build has no CA bundle until its certificate
  script runs — 0 trusted roots, and every host-side fetch fails); the container
  runtime is found *and running* (a stopped daemon looks like a missing image to
  `image inspect`); the image is present, its version matches the shim's (F1.9), and
  a container of it actually starts; the vulnerability database and the name index
  are present and current, with each ecosystem's count; the SELinux label on the
  tree on an enforcing host; which Claude Code or Kiro configuration names the
  server, and whether it is disabled. One line per check, exit 1 if any would fail a
  scan. `--network` (or `network: true`) adds one bounded TCP connect per host a
  first run and `full` need, honouring every mirror setting; without it doctor opens
  no socket. A `scan_status` that reports FAILED now points at it.

- **How long each Scanner took.** `duration_s` on every entry of `run.json`'s
  `scanners`, on each line of `scan_status` (and on its "Completed so far" progress
  while a scan runs), and one line in `SUMMARY.md`: *"slowest: checkov 40.9s"*. The
  fleet runs concurrently, so the slowest Scanner is roughly what a scan costs. The
  corpus report gains `scan_s` and per-Scanner timings.

- **The shim carries the tree hash it was built beside.** A build hook writes
  `valvur/_build.py` into the wheel — the same digest over the same inputs the
  image records in `/etc/valvur/inputs.sha256` — and a scan compares the two,
  reading the image's once per image id. Different trees behind the same version
  (the hole `0.1.0rc1` fell through, which F1.9's version label cannot see) is now
  a warning in `run.json` (`build: {shim, image, match}`), `SUMMARY.md`,
  `scan_status` and `doctor`'s image line — never a refusal.
- **One bake file; each architecture built natively.** `docker-bake.hcl` is the
  one place the image build lives — `dev` for a local or CI image, `release` for a
  manifest pushed by digest — and `CONTRIBUTING.md`, `ci.yml`, `corpus.yml` and
  `release.yml` all build through it. The release builds amd64 and arm64 on their
  own native runners side by side and merges them into one index with
  `imagetools create`; QEMU is gone from the release.
- **Checkov 3.2.517 → 3.3.17**, through the lock: `requirements-checkov.in` moved,
  `scripts/lock-checkov.sh` regenerated the lock with the asteval override intact
  (Dependabot's own regeneration had dropped it, restoring the vulnerable pin —
  the self-scan gate refused that PR). Same 13 findings on the fixture. 3.3.17
  pulls in python-ecdsa, whose Minerva timing advisory (CVE-2024-23342) has no fix
  and none coming; accepted in `.security-scan.toml` with the reason and a
  one-year expiry, since Checkov never signs anything in a scan. ruff 0.16.7.
- **The three Checks run in one container.** `python -m valvur.checks batch` runs
  licence-file, ai-artifact and dependency-reality in one container start instead
  of three — nine container starts a scan became seven — with three ScannerRuns,
  three coverage contracts and each Check's findings and failures its own, as
  before. The batch carries the Profile's network grant (dependency-reality's on
  `full`, none on `offline`) and runs that Check last. Measured on the fixture on
  a loaded Mac: about four seconds off every scan.
- **Checkov hash-locked, in its own virtual environment.** `requirements-checkov.txt`
  pins Checkov and every one of its 96 transitive packages by version and sha256,
  and the image installs from it with `--require-hashes` into `/opt/checkov`, which
  shares nothing with valvur's interpreter — the system site-packages went from 96
  packages and 191MB to valvur alone. Regenerate with `scripts/lock-checkov.sh`;
  Dependabot watches the lock. The image is the same 576MB. Found on the way: the
  Dockerfile's `… && find … || true` let a failed `pip install` produce an image
  without Checkov and report success; scoped, and a test refuses the shape. And
  found by the lock's first self-scan: Checkov pins `asteval==1.0.6`, which has
  two sandbox-escape advisories fixed in 1.0.9 — the lock overrides it to 1.0.10
  (`requirements-checkov.overrides`, with the reason), so the image ships a
  Checkov that upstream's own users do not get.
- **`MaverickHQ/valvur-action`.** A composite GitHub Action: install the shim (a
  PyPI pin, a git source, or the `valvur` on PATH), install cosign so the name
  index's signature is verified, restore the index from the Actions cache, `valvur
  update`, `valvur scan`, read `run.json` into outputs, upload `results.sarif` to
  code scanning, `valvur gate`. One `uses:` line for CI adoption; this repository's
  own self-scan job uses it on every commit, with the shim from the tree under test.
- **A scan budget.** Over MCP a scan has a 300-second budget unless the client
  passes `budget_s` (0 for none); on the CLI none unless `--budget SECONDS`. Past
  it no new Scanner starts, the running ones are stopped, and the result is
  written incomplete with each cut Scanner named — *"cut by the 300s budget after
  300s"* / *"not started: the 300s budget was spent before its turn"* — in
  `run.json` (`budget: {seconds, cut}`), `SUMMARY.md`, `scan_status` and the gate.
  A cut is not a cancel: the Scanners that finished are a result.
- **`scan_cancel`, and `--jobs`.** A `scan_cancel` MCP tool stops a running scan
  the way Ctrl-C does on the command line (F1.11): its containers are killed — one
  `kill` for all of them, 2.7s for eight, measured — nothing is written, the
  previous results stand, and `scan_status` reads CANCELLING then CANCELLED rather
  than FAILED. A cancel stops that workspace's fleet, not another's. `valvur scan
  --jobs N` bounds how many Scanners run at once, honoured by the fleet's executor;
  `VALVUR_JOBS` sets the same default for the MCP server, for a Docker Desktop whose
  memory cannot start eight containers together.
- **`valvur gate` and `valvur cache`.** `gate [path] [--fail-on SEVERITY|any]
  [--no-inconclusive]` reads the last scan's `run.json` and `findings.json` and
  exits 1 if the result should not ship: an incomplete run, a lapsed suppression
  (at every threshold), an active finding at or above the threshold (default
  `high`; suppressed findings and coverage notes are never counted), or — asked for
  — an `inconclusive` scan. Exit 2 when there are no results. Under GitHub Actions
  each reason is a `::error::` annotation. It replaces the Python heredoc that
  `ci.yml` and `release.yml` each carried a copy of; the self-scan gate is now
  `valvur gate . --fail-on any --no-inconclusive`. `cache` lists the database, the
  index (with each ecosystem's count) and the KEV copy with size and age;
  `--clear` removes them under the exclusive cache lock, never the directory or
  the lock file.
- **`scan_status` names the next two moves.** After a scan with active findings:
  `explain_finding <fingerprint>` for the top-ranked one, with its location and
  title, and `REMEDIATION.md`'s first action (`action 1 of N: …`). An agent's
  first scan (22.G.1) never called `explain_finding` because nothing pointed at it.

### Changed

- **A licence valvur could not read is a coverage note, and casts no doubt.**
  `valvur.licence.dependencies-unreadable`, `dependency-unknown` and `unidentified`
  were active, low Findings, so a project with nothing wrong in it read `findings`
  — eight of the twelve corpus repositories carried one, and awesome-cursorrules
  read `findings` on a `LICENSE` valvur has no signature for and nothing else. They
  now join the coverage notes: never active, never seen by `valvur gate` at any
  threshold, counted as `not covered`, listed in `SUMMARY.md` under *What valvur
  could not read* — and, unlike the existence and lockfile gaps, they do not make a
  nil result `inconclusive`: a licence we could not read is not a vulnerability we
  did not look for. A missing licence file, a contradiction between `LICENSE` and
  the package metadata, and a copyleft dependency in a permissive project are facts
  about the project and stay Findings (task 23.5.5; F4.6 annotated).
- **`REMEDIATION.md` proposes actions for Findings, never for coverage notes.**
  Every note went through the action grouper, and the lockfile gap — *"npm
  dependencies were not checked for known vulnerabilities"* — came out as **"Remove
  the hallucinated dependencies"** on every repository without a lockfile, and from
  there into `scan_status`'s *"REMEDIATION.md, action 1 of N"*. Notes are now counted
  aside in one line and left to `SUMMARY.md`.
- **One upgrade target per action, the minimal one.** Trivy reports a fix per
  release line, comma-joined — `"2.2.2, 1.0.2"` for json5 1.0.1 — and the adapter
  copied the string, so the proposal read *"so `json5` reaches 2.2.2, 2.2.2,
  1.0.2"*. The adapter now takes the smallest fix above the installed version, as
  OSV's already did; and a root upgrade names what *each* transitive package must
  reach — *"Upgrade `webpack` so `json5` reaches 1.0.2 and `loader-utils` reaches
  1.4.2"* — where it used to write the highest fix in the group after whichever
  package the first finding named.
- **The README lists the four LLM-output-to-sink rules as what they are** —
  three taint rules whose only sources are the OpenAI, Anthropic and Gemini SDK
  calls, and one string-built-SQL pattern, none of which has fired on twelve real
  repositories including an LLM tool — rather than as a feature (task 24.2; F3.10
  annotated; `POSITIONING.md` records the measured limit).
- **The README says what OSV-Scanner adds, measured.** On twelve real repositories
  `full` added 121 Go standard-library advisories on the one Go project (keyed on
  `go.mod`'s `go` directive, which Trivy reports only from binaries), one disputed
  Python advisory, and nothing on the other ten. It stays on `full`, with that
  number beside it; `scripts/corpus.py compare` repeats the measurement from any
  two corpus reports, and the weekly corpus run uploads it.
- **A failure reason on `scan_status` is never cut mid-sentence.** It was cut at
  80 characters — *"…no package-name index for PyPI, so"* — which was the one
  sentence the agent needed whole. Now every line of the reason is shown, indented
  under the Scanner's name, and only the number of lines is bounded (six, then
  "… N more line(s) in run.json").
- **A first `scan` fetches what is absent, and says so.** Measured against `0.2.0`
  over MCP with an empty cache, the first `scan` finished `complete: False` — Trivy
  and the dependency-reality Check both failed, each naming `valvur update`, which
  an agent cannot run. Now a scan that finds the vulnerability database or the
  package-name index *absent* fetches it first — the way it already pulled an absent
  image — and reports it on `scan_status` (*"Now: fetching the vulnerability
  database (119MB) — the first run only"*) and on the terminal. Measured from an
  empty machine: **110s** to a complete result, one tool call. A *stale* database
  or index is still never refreshed by a scan; the warning stands and you decide.
  `valvur update` is unchanged and remains the way to refresh. A fetch that fails
  costs only the Scanner that needed it, and that Scanner's failure says what went
  wrong; a scan never starts the seven-minute registry walk `valvur update` falls
  back to. A refused index signature still stops the scan.

## [0.2.0] — 2026-09-13

The first release anyone can install: the repository and both GHCR packages are
public, the image is published for `linux/amd64` and `linux/arm64`, and the shim
pulls the published image rather than a local development tag. Everything below was
on `main` between the release candidate and this tag.

### Changed — BREAKING

- **A scan can now report `inconclusive`.** Previously `status` was `findings` or
  `clean`; there is now a third value, for a scan that found nothing against a
  vulnerability database too old for that to be evidence. Anything parsing `status`
  and treating "not `findings`" as "safe" needs updating. What was *found* is real
  however old the data — only absence needs current data to mean anything.

  Keep the database current cheaply; the check costs one file read when it is:

  ```bash
  valvur update --if-stale
  ```

- **`Ctrl-C` now stops a scan.** It previously left the scanner containers running to
  completion, because the container runtime's daemon owns their lifecycle. An
  interrupted scan writes no results and is not reported as a failure.

- **One scan per project at a time.** A second concurrent scan of the same directory
  is refused with a message rather than silently spoiling the first run's status diff.

- **The image is published for `linux/amd64` as well as `linux/arm64`.** `0.1.0rc1`
  was arm64 only — unusable on most CI, most Linux desktops and every Intel Mac.

- **Two profiles, `offline` and `full`, replacing `quick`/`standard`/`deep`**
  ([ADR-0016](docs/adr/0016-two-profiles-split-on-the-network-boundary.md)). The old
  set was split along *speed* while being described as a network boundary, and `deep`
  was byte-identical to `standard` — it promised more and delivered exactly
  `standard`.

  **The retired names still resolve, so existing configuration keeps working:**

  | old | new | |
  |---|---|---|
  | `quick` | `offline` | now also runs Checkov and Syft, which need no network |
  | `standard` | `full` | |
  | `deep` | `full` | it was never different |

  `offline` is now the **default**. The target market cannot send code or dependency
  manifests anywhere, and the dependency-reality check does transmit package names,
  so reaching the network is something you opt into rather than acquire by typing
  `valvur scan`.

- **`offline` now finds what `full` finds.** Trivy excludes development dependencies
  by default; valvur did not pass `--include-dev-deps`. Measured on a real project,
  `offline` reported 0 CVEs where `full` found 24 — the same 24, in the same
  lockfile, one flag apart. Build and test tooling runs on developer machines and in
  CI, which is precisely the supply-chain surface this tool exists to cover.

### Added

- **The package-name index is published, and `valvur update` pulls it.** Every name
  on PyPI, npm, RubyGems, Packagist and crates.io, built once a day by a workflow in
  this repository and pushed to `ghcr.io/maverickhq/valvur-index` as a cosign-signed
  OCI artifact — 34MB, seconds, instead of every machine walking the registries for
  eight minutes. The signature is verified when `cosign` is installed and its state is
  recorded; a refused signature stops the update. The walk remains as the fallback and
  as `valvur update --build-index`. `VALVUR_INDEX_REPOSITORY` and
  `VALVUR_INDEX_INSECURE` mirror it the way the database is mirrored
  ([ADR-0018](docs/adr/0018-offline-package-name-index.md), amended).
- **Ruby, PHP and Rust dependencies are checked for existence, offline.** `Gemfile`
  and `*.gemspec` against RubyGems (case-sensitive, as the registry is),
  `composer.json` against Packagist, `Cargo.toml` — every dependency table, workspace
  members and `package =` renames included — against crates.io, whose list is
  streamed out of its database dump. On `full` each also gets first-publish age.
  Five ecosystems offline; JVM and Go stay `full`-only.
- **`valvur update` pulls the image, and a scan that has to pull it says so.**
  The image was fetched silently by the runtime on the first *scan* — measured
  through Kiro, where the first tool call looked hung for as long as the pull took.
  Now `update` pulls it first, streaming the runtime's progress; a scan that finds it
  missing pulls it and reports *"pulling ghcr.io/…:0.2.0 (240MB) — the first run
  only"* on `scan_status` and on the CLI, with the size read from the registry's
  manifest when it states one. A failed pull is a named failure with the runtime's
  words and the command that fetches it by hand.
- **Checkov runs only where there is infrastructure to analyse.** It costs about ten
  seconds of fixed startup whatever it finds, so a repository with no Dockerfile,
  terraform, Kubernetes manifests, CI workflows or templates went from ~18s to ~7s.
  Detection is biased towards scanning when unsure, and the skip is reported in
  `SUMMARY.md` and `run.json` — a scanner that did not run must never look like one
  that ran and found nothing.
- **`[scan] exclude` in `.security-scan.toml`** — repo-relative paths a project has
  chosen not to scan, for deliberately vulnerable test fixtures and the like. Never a
  default: the count of excluded findings and the paths responsible both appear in
  the output.
- **`scripts/verify-offline.py`** — checks both halves of the non-exfiltration claim,
  the containers and the host shim, and reports what it cannot prove as well as what
  it can.
- **`run.json` now records** the profile, the scanners it did not run and why, the
  scanners skipped for having nothing to analyse, and what any exclusion cost.

### Fixed

- **`0.1.0rc1` could not find its own image.** The published shim had the image name
  hard-coded as `valvur:dev` — a local development tag nobody else has — and never
  pulled the published `ghcr.io/maverickhq/valvur:0.1.0rc1`. A fresh install's first
  scan failed with "image not found". Found on 2026-09-12 by running the rc through
  Kiro on a machine that happened to have a `valvur:dev`: it used that, months newer
  than the shim, and the version check passed because both said `0.1.0rc1`. The tag
  is now derived from the shim's version (task 12a.2), and the image records what it
  was built from so a mismatch is caught (22.C.1).

- **`scan_status` no longer returns instantly.** It waits up to fifteen seconds for
  the scan to settle before answering, because an agent polls exactly as fast as the
  tool lets it: Claude Code polled fourteen times, and Kiro ten — **two thirds of
  what a scan cost in model credits was polling**, measured against the rc.

- **Dependency findings now say what to upgrade to.** `fixed_version` was declared
  and never populated, so the remediation proposal restated that a vulnerability
  existed without saying what to do about it. It now names the *minimal* upgrade —
  OSV publishes a fix per release line, so `brace-expansion 1.1.15` carries fixes
  1.1.16, 2.1.2 *and* 5.0.7, and taking the first would advise a major-version jump
  where a patch exists.
- **Remediation no longer proposes a downgrade.** Distinct major lines of one package
  were merged into a single action, telling a 5.0.7 install to "upgrade to 1.1.18";
  and within a group the version named was whichever finding was grouped first rather
  than the one that clears them all. Case variants (`Pillow` vs `pillow`) were also
  proposed as two separate upgrades, the second undoing the first.
- **The same CVE from two scanners is now one finding.** Trivy reports the lockfile
  *format* (`pnpm`) where OSV reports the ecosystem (`npm`), so identical
  vulnerabilities never merged.
- **A missing report is a failure, not a clean result.** "No package sources found"
  — which OSV-Scanner emits for a project with a `pyproject.toml` and no lockfile —
  was treated as a crash, marking the whole run incomplete.
- **Dotfile paths keep their leading dot.** `lstrip("./")` takes a character set
  rather than a prefix, so `/.github/workflows/ci.yml` was reported as
  `github/workflows/ci.yml` — a path that does not exist, with a fingerprint no
  suppression could match.
- **A container that fails to start now says so.** The workspace probe discarded
  stderr, so a failed image pull was reported as "the container cannot read the
  workspace", sending the reader to check mount permissions for an authentication
  problem.
- **The licence check no longer states as fact what it cannot read.** npm licence
  metadata lives inside installed packages, not the lockfile; reporting "618
  dependencies declare no licence" asserted something unreadable rather than absent.
  Workflow files, lockfiles and GitHub Actions are no longer counted as dependencies.
- **Vendored code is excluded**, and its count reported. On a real project, 30% of
  findings came from a dependency's own test fixtures.
- **Secrets in gitignored files are ranked honestly** rather than as leaks.
- valvur no longer scans its own results folder, which produced findings about
  findings that compounded on every run.

### Security

- The version is now derived from package metadata in one place. It previously lived
  in five, and had already drifted: the shim ran as `0.1.0.dev0` while writing
  `0.1.0rc1` into `results.sarif` — a provenance artifact claiming a version the
  running code was not.

## [0.1.0rc1] — 2026-08-31

First published release candidate. Offline-first scanning, MCP server and CLI, the
layered results contract, exploit-aware ranking via CISA KEV and FIRST EPSS,
suppressions with mandatory expiry, and the checks built for AI-generated code:
slopsquat detection, agent-config auditing, hidden Unicode and LLM-output-to-sink
taint.
