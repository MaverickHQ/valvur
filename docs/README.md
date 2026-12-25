# valvur's documentation

[README](../README.md) · every document, by who reads it.

## Using valvur

| document | for |
|---|---|
| [How it works](HOW-IT-WORKS.md) | why nothing leaves your machine and how to check it, every check, and how findings are ranked |
| [AI coding agents](AGENTS.md) | the Claude Code plugin, the Kiro power, eleven MCP clients, the seven tools and their permissions |
| [Command line](CLI.md) | the commands, what a first scan fetches, the Results Folder, and the two settings files |
| [CI](CI.md) | the gate, the GitHub Action, the image as a pipeline step, and GitLab |
| [Air-gapped use](AIR-GAPPED.md) | a mirror for each data source, and the recipe that was measured |
| [Examples](examples/) | a GitHub Actions workflow and a GitLab job |

## Evaluating valvur

| document | for |
|---|---|
| [Evaluating valvur](EVALUATING.md) | the audit: verification commands, the three Statuses, the Score, and what valvur does not claim |
| [Rules](RULES.md) | each static-analysis rule's true and false positives, measured |
| [DefectDojo](DEFECTDOJO.md) | importing `results.sarif` in your own pipeline, and what arrives, measured |
| [Dependency-Track](DEPENDENCY-TRACK.md) | uploading `sbom.cdx.json` in your own pipeline, and what arrives, measured |
| [CWE and OWASP](OWASP-MAPPING.md) | the identifiers each rule is mapped to, generated from the mapping, and each list's categories none is mapped to |
| [Acceptance records](acceptance/) | each phase's exit, measured on Linux and on a Mac |
| [Security policy](../SECURITY.md) | supported versions, and how to report a vulnerability privately |

## Inside valvur

| document | for |
|---|---|
| [The shim and image protocol](PROTOCOL.md) | what the host and the Scan Container exchange |
| [Architecture decisions](adr/) | each locked decision, its reasons, and what was rejected |
| [Vocabulary](../CONTEXT.md) | the terms the code and the documents use, exactly |
| [Contributing](../CONTRIBUTING.md) | the setup, the tests, and what is refused on principle |
| [Maintainers](../MAINTAINERS.md) | who can change what ships, and what you can rely on |

## Running the project

| document | for |
|---|---|
| [Releasing](RELEASING.md) | the release pipeline, its rehearsal, and how to verify a release |
| [Maintenance](MAINTENANCE.md) | the weekly routine that keeps the repository current |
| [OpenSSF Best Practices](BEST-PRACTICES.md) | the answers to the badge's criteria |
| [Listings](LISTING.md) | the GitHub page, and the text the plugin and power directories ask for |
| [The MCP Registry's entry](mcp-registry/) | `server.json`, which each release moves and publishes |
| [The README's screens](media/) | the CLI's own output on the acceptance set, as `scripts/media/capture.py` recorded it |
| [The README's images](images/) | those screens set by `scripts/media/compose.py`: the header and the social preview; the mark, and the icon the listings show |
| [Hand-offs](handoffs/) | each spec built since 1.7.0: its branch, its gate, and a record of every phase |
| [Release gates](release/) | each spec's gate record: the commit, the scans run on it and how each ended, the known limits |
| [History](history/) | closed plans, reviews and the parked path to OWASP |
| [Changelog](../CHANGELOG.md) | what each version changed |
