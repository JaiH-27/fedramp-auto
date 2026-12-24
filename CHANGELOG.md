# Changelog

Notable changes to FedRAMP-Auto are recorded here. The first release, 0.1.0, is an alpha.

## [Unreleased]

### Added

- CloudFormation YAML templates (`*.yaml`, `*.yml`) are parsed, including short-form intrinsics such as `!Ref`, `!Sub` and `!GetAtt`, with source lines for annotations (#39). PyYAML is now a direct dependency; only its safe loader is used.

### Changed

- `skipped_yaml_templates` in `scan_result.json` now counts only YAML templates that failed to parse, rather than every YAML template (#39).

## [0.1.1] - 2026-12-14

0.1.0 can hang indefinitely on a scan with the LLM fallback on (the default); upgrade, or use `--no-llm` with 0.1.0.

### Fixed

- The LLM fallback now honours `OLLAMA_TIMEOUT` and caps generation length, so a scan can no longer hang on a stalled model (#38, #45).
- CLI help text is plain ASCII (no replacement characters on legacy Windows consoles) and states that results are not a compliance assessment (#42).

### Added

- Scans warn when they skip CloudFormation YAML templates and record the count as `skipped_yaml_templates` in `scan_result.json` (#39, #44).

## [0.1.0] - 2026-12-14

### Added

- Scan Terraform, Azure ARM JSON, and synthesized AWS CDK or CloudFormation templates.
- Map infrastructure evidence to NIST 800-53 controls and generate baseline gap reports.
- Produce remediation guidance, OSCAL SSP drafts, and a local web dashboard.
- Run scans in GitHub Actions and update pull request comments with coverage and gap changes.
- Send optional scan summaries to a configured webhook, with timestamped HMAC signatures when a secret is configured.
- Show resource source locations and notice-level evidence annotations for changed resources in pull requests.
- Compare control mappings against explicitly supplied accuracy fixtures; LLM evaluation requires human-reviewed labels and an explicitly selected local model.

### Notes

- Reported KSI-style identifiers are project-defined control checks; they are not FedRAMP's published KSI identifiers. Results are evidence and gap information, not a compliance determination or authorization.

### Experimental

- Self-hosted GitHub App receiver (`fedramp-auto serve-app`, `pip install "fedramp-auto[github-app]"`): signature-checked webhook intake on loopback, one installation token per job, local scan of the pull request head, and a neutral Checks API check run with notice annotations on changed resources. It is included in the package but is not part of the supported v0.1.0 workflow, and its interface may change. Setup: [docs/github-app.md](docs/github-app.md).
