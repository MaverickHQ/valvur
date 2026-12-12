# OpenSSF Best Practices: the answers

The answers to every criterion of the OpenSSF Best Practices badge's *passing* level,
each with a link to its evidence. The owner submitted them at bestpractices.dev on
2026-12-12 and the badge is *passing*: [project 18071](https://www.bestpractices.dev/projects/18071).
The form holds these answers with each link written in full; when the tree moves, this
page is corrected first and the form after it. `tests/test_best_practices.py` holds
this page to the criteria's identifiers, and the link check reads it.

Each line is the criterion's identifier, the answer (**Met**, **Unmet** or **N/A**),
and why. Six answers were the owner's to give, and each says what the owner said.

## Basics

- **homepage_url**: Met. https://github.com/MaverickHQ/valvur, the repository and its README. [README](../README.md)
- **description_good**: Met. The README's first line says what valvur does: a fully offline security scanner for AI-generated code. [README](../README.md)
- **interact**: Met. The README says how to install it, report a problem and contribute. [README, Community and support](../README.md#community-and-support)
- **contribution**: Met. Contributions are pull requests, preceded by an issue for anything large. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **contribution_requirements**: Met. Tests first, `scripts/verify.sh` green (lint, types, traceability, tests, build), Conventional Commits. [CONTRIBUTING.md](../CONTRIBUTING.md), [the pull request template](../.github/PULL_REQUEST_TEMPLATE.md)
- **floss_license**: Met. Apache-2.0. [LICENSE](../LICENSE)
- **floss_license_osi**: Met. Apache-2.0 is OSI-approved. [LICENSE](../LICENSE)
- **license_location**: Met. `LICENSE` at the repository's root. [LICENSE](../LICENSE)
- **documentation_basics**: Met. The README, and the documents under `docs/`. [README](../README.md), [EVALUATING.md](EVALUATING.md)
- **documentation_interface**: Met. The MCP tools' inputs and outputs, the CLI's commands, and the container protocol. [the MCP tools](../src/valvur/data/skills/valvur/references/tools.md), [PROTOCOL.md](PROTOCOL.md)
- **sites_https**: Met. The repository, PyPI and GHCR serve HTTPS only. [README](../README.md)
- **discussion**: Met. GitHub issues and pull requests: searchable, addressable by URL, open to anyone. [the issue tracker](https://github.com/MaverickHQ/valvur/issues)
- **english**: Met. Every document is in English, and reports are taken in English. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **maintained**: Met. Releases and changes are recorded as they happen. [CHANGELOG.md](../CHANGELOG.md)

## Change control

- **repo_public**: Met. https://github.com/MaverickHQ/valvur. [README](../README.md)
- **repo_track**: Met. git records each change, its author and its time; commits on `main` are signed. [MAINTAINERS.md](../MAINTAINERS.md)
- **repo_interim**: Met. Every change lands on `main` through a pull request as it is made, not only at a release, so the versions between releases are public. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **repo_distributed**: Met. git. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **version_unique**: Met. Each release has one version, held equal on every surface by a test. [RELEASING.md](RELEASING.md)
- **version_semver**: Met. Semantic Versioning. [CHANGELOG.md](../CHANGELOG.md)
- **version_tags**: Met. Each release is a signed tag `v<version>`. [RELEASING.md](RELEASING.md)
- **release_notes**: Met. Each release's section in the changelog, in Keep a Changelog's form. [CHANGELOG.md](../CHANGELOG.md)
- **release_notes_vulns**: Met. A release that fixes a vulnerability with a CVE names it under *Security*: 1.6.2's section names each one it fixed in the image, by package. [CHANGELOG.md](../CHANGELOG.md), [SECURITY.md](../SECURITY.md)

## Reporting

- **report_process**: Met. GitHub issues, with the tarball `valvur doctor --bundle` writes. [README, Community and support](../README.md#community-and-support)
- **report_tracker**: Met. GitHub issues. [the issue tracker](https://github.com/MaverickHQ/valvur/issues)
- **report_responses**: Met. No bug report from a user was filed in the 12 months to 2026-12-12, in the tracker or, the owner confirms, by any other route, so none is unanswered. [the issue tracker](https://github.com/MaverickHQ/valvur/issues)
- **enhancement_responses**: Met. No enhancement request from a user was filed in the 12 months to 2026-12-12, in the tracker or, the owner confirms, by any other route. [the issue tracker](https://github.com/MaverickHQ/valvur/issues)
- **report_archive**: Met. Every issue and its replies stay public on GitHub. [the issue tracker](https://github.com/MaverickHQ/valvur/issues?q=is%3Aissue)
- **vulnerability_report_process**: Met. The security policy, linked from the README. [SECURITY.md](../SECURITY.md)
- **vulnerability_report_private**: Met. GitHub's private vulnerability reporting. [SECURITY.md](../SECURITY.md)
- **vulnerability_report_response**: Met. The policy promises acknowledgement within 5 working days; the owner confirms no vulnerability report was received in the 6 months to 2026-12-12. [SECURITY.md](../SECURITY.md)

## Quality

- **build**: Met. `uv build` makes the package and `docker buildx bake` the image, from source, in CI on every pull request. [CONTRIBUTING.md](../CONTRIBUTING.md), [ci.yml](../.github/workflows/ci.yml)
- **build_common_tools**: Met. hatchling, uv, Docker Buildx. [pyproject.toml](../pyproject.toml), [docker-bake.hcl](../docker-bake.hcl)
- **build_floss_tools**: Met. Every tool in the build is FLOSS. [NOTICE](../NOTICE)
- **test**: Met. pytest, released with the project; how to run it is in CONTRIBUTING. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **test_invocation**: Met. `pytest`, as Python projects do. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **test_most**: Met. About three thousand unit tests, end-to-end tests against the real container, and a CI job that reverts each hunk of a change to see a test notice. [ci.yml](../.github/workflows/ci.yml)
- **test_continuous_integration**: Met. Every pull request runs the tests on Python 3.11, 3.13 and 3.14, end to end on amd64 and arm64. [ci.yml](../.github/workflows/ci.yml)
- **test_policy**: Met. Every change is test-driven: a failing test first, then the code. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **tests_are_added**: Met. Each recent phase's changes came with their tests, recorded in each phase's exit. [docs/acceptance](acceptance/r21.md)
- **tests_documented_added**: Met. The pull request template's first item. [the pull request template](../.github/PULL_REQUEST_TEMPLATE.md)
- **warnings**: Met. ruff, with the bugbear and bandit rule sets, and mypy. [pyproject.toml](../pyproject.toml)
- **warnings_fixed**: Met. CI fails on any ruff or mypy warning. [ci.yml](../.github/workflows/ci.yml)
- **warnings_strict**: Met. ruff's `E, F, I, UP, B, S, RUF` sets, and a `noqa` carries its reason. [pyproject.toml](../pyproject.toml)

## Security

- **know_secure_design**: Met, as the owner confirms of themselves. The design's security decisions are recorded as ADRs: a sealed container, source copied in and never mounted, no network on the default Profile. [the ADRs](adr/0001-thin-host-shim-read-only-container.md)
- **know_common_errors**: Met, as the owner confirms of themselves. The constraint tests hold the mitigations: exfiltration, isolation, supply chain, interruption. [EVALUATING.md](EVALUATING.md)
- **crypto_published**: Met. valvur uses only published algorithms: SHA-256, and Sigstore's signatures, verified by cosign. [AIR-GAPPED.md](AIR-GAPPED.md)
- **crypto_call**: Met. valvur implements no cryptography; it calls Python's `hashlib` and `ssl`, and cosign. [PROTOCOL.md](PROTOCOL.md)
- **crypto_floss**: Met. Python and cosign are FLOSS. [NOTICE](../NOTICE)
- **crypto_keylength**: N/A. valvur creates no keys; it verifies signatures made by others. [AIR-GAPPED.md](AIR-GAPPED.md)
- **crypto_working**: Met. No broken algorithm secures anything: SHA-256 for integrity; MD5 and SHA-1 appear nowhere in a security mechanism. [SECURITY.md](../SECURITY.md)
- **crypto_weaknesses**: Met. No SHA-1 or CBC mode in a security mechanism. [SECURITY.md](../SECURITY.md)
- **crypto_pfs**: N/A. valvur implements no key agreement; TLS is Python's, at its defaults. [SECURITY.md](../SECURITY.md)
- **crypto_password_storage**: N/A. valvur stores no passwords; it has no accounts. [README, Privacy](../README.md#privacy)
- **crypto_random**: N/A. valvur generates no cryptographic keys or nonces. [README, Privacy](../README.md#privacy)
- **delivery_mitm**: Met. PyPI and GHCR over HTTPS, with PyPI's attestations and the image's signed provenance. [RELEASING.md](RELEASING.md)
- **delivery_unsigned**: Met. Every binary the image fetches is checked against a pinned SHA-256, and releases are verified by their provenance. [Dockerfile](../Dockerfile)
- **vulnerabilities_fixed_60_days**: Met, by the owner's judgement. No vulnerability in valvur's own code is open: the release gate scans valvur with itself, clean, before each release, and a nightly run scans the published image. Two dependencies that reach the image only through Checkov carry advisories with no fixed release: python-ecdsa's CVE-2024-23342, which its maintainers will not fix and no scan exercises (valvur signs nothing), and four against orjson published on 2026-12-08 and 2026-12-10. Each is recorded with its reason and the date it expires. [osv-scanner.toml](../osv-scanner.toml), [RELEASING.md](RELEASING.md)
- **vulnerabilities_critical_fixed**: Met. The self-scan gate blocks a release with an active finding. [RELEASING.md](RELEASING.md)
- **no_leaked_credentials**: Met. Gitleaks scans the repository and its history on every pull request; planted test credentials are assembled at runtime. [ci.yml](../.github/workflows/ci.yml)

## Analysis

- **static_analysis**: Met. ruff, mypy, and valvur's own scan of itself (Opengrep, Gitleaks, zizmor, Trivy, OSV-Scanner) on every pull request. [ci.yml](../.github/workflows/ci.yml)
- **static_analysis_common_vulnerabilities**: Met. ruff's bandit rules, and Opengrep's rules for injection, unsafe deserialisation and weak cryptography. [rules](../rules/python-security.yaml)
- **static_analysis_fixed**: Met. The self-scan gate fails on any active finding, at any severity. [ci.yml](../.github/workflows/ci.yml)
- **static_analysis_often**: Met. On every pull request. [ci.yml](../.github/workflows/ci.yml)
- **dynamic_analysis**: Met. ClusterFuzzLite fuzzes the parsers of untrusted text for five minutes on every pull request, a release's included, and nightly. [fuzz.yml](../.github/workflows/fuzz.yml)
- **dynamic_analysis_unsafe**: N/A. valvur is Python, a memory-safe language. [pyproject.toml](../pyproject.toml)
- **dynamic_analysis_enable_assertions**: Met. The tests run with Python's assertions on, as pytest requires. [CONTRIBUTING.md](../CONTRIBUTING.md)
- **dynamic_analysis_fixed**: Met. What the fuzzer has found is fixed in the next release: a TOML file nested past Python's limit ended a scan, and 1.5.3 fixed it. [CHANGELOG](../CHANGELOG.md)
