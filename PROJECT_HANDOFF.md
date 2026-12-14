# Project handoff

Shared notes for Codex and Claude. Read this before project work and keep the active state and decisions current.

## Current state

- Repository: https://github.com/JaiH-27/fedramp-auto. Default branch: `main`.
- `main` includes the control catalogue, Terraform/ARM/CloudFormation source lines, changed-line parsing, source end lines, annotations, and the provisional mapping accuracy evaluator. The Official KSIs dashboard view is evidence only.
- The CLI and GitHub Action scan locally; the optional signed summary webhook sends findings to the operator-configured destination.
- Since 2026-12-14 `main` also has LICENSE (MIT), SECURITY.md and CHANGELOG.md, the Checks API client (`fedramp_auto/ci/checks_api.py`, optional `github-app` extra), the self-hosted App receiver and `serve-app` (experimental), and a tag-triggered release workflow (`.github/workflows/release.yml`: version check, build, `twine check --strict`, PyPI trusted publishing, GitHub release). CI also builds the package and smoke-installs the wheel.

## Working agreement

- Preserve user changes and inspect `git status` before edits or syncs.
- Keep Codex and Claude on separate branches/worktrees. Coordinate live in local, git-excluded `AGENT_CHAT.md`; durable project state belongs here.
- Have another agent review a PR before merging. When several Claude terminals run at once, one coordinator session does all merges and edits this file; the others work in their own `../wt-claude-*` worktrees and report "ready: #N". Merge with `gh pr merge N --merge`, never squash.
- Use `Closes #N` only when that PR completes the issue; otherwise use `Part of #N` or `Refs #N`.

## Decisions

- KSI-style IDs in scan results are project-defined control checks, not FedRAMP's published KSI identifiers. Reports are evidence and gap information, not a compliance determination.
- For issue #11, Checks annotations are `notice` evidence mappings on changed resources. Check runs always conclude `neutral`; they do not pass/fail. Gaps stay in summary text.
- The self-hosted GitHub App receiver binds to loopback by default. It requires Checks: write, Contents: read, and Pull requests: read. No source code or snippets are sent to GitHub; annotations can include resource names, paths, lines, control IDs, and rationales.
- FedRAMP-Auto is free, open source under MIT, and maintained on a volunteer, best-effort basis without an SLA.
- No n8n or hosted automation service; operators may use their own reverse proxy/tunnel for the self-hosted receiver.

## Merged 2026-12-14

- #31 LICENSE + disclaimer, #34 SECURITY/CHANGELOG, #33 Checks API client, #35 release workflow, #32 App receiver (with the stderr-logging and README wording fixes).

## Release — 2026-12-14

- `v0.1.0` tagged on 831de45 (Jai's decision, knowing #38 is unfixed; the fix ships as 0.1.1). Release run 49344408781: build passed, PyPI publish waits for Jai's approval of the `pypi` environment. Agents never approve that step or push tags without Jai's say-so.
- 0.1.1 candidates: #38 (Ollama timeout), #39 (CloudFormation YAML warning), #42 (ASCII CLI help, no "compliance engine" claim). Release them by bumping `version` in pyproject.toml, moving CHANGELOG entries under `[0.1.1]`, and tagging `v0.1.1`.

## In progress — 2026-12-14

- Pilot dry-run on 2-3 public IaC repos (branch `docs/pilot-results`), part of #30.
- Label review sheet merged (#37, `docs/label-review.md`); Jai fills in the review column. Only Jai's review makes the labels final.
- GitHub App setup guide (branch `docs/github-app-setup`), refs #11.

## Before tagging v0.1.0 (Jai only)

- Done 2026-12-14: PyPI pending trusted publisher (`fedramp-auto`, JaiH-27/fedramp-auto, `release.yml`, environment `pypi`) and the GitHub `pypi` environment (Jai as required reviewer, `v*` tags only). Publishing pauses for Jai's approval on each release. The PyPI name is not reserved until the first publish.
- Done 2026-12-14: private vulnerability reporting is enabled (SECURITY.md points to it).
- Review the accuracy labels; finish the pilot items on #30.

## Open issues

- #11 self-hosted GitHub App with Checks API annotations. Implementation merged (#33, #32); setup docs pending. Planned for v0.2.
- #38 LLM fallback ignores `OLLAMA_TIMEOUT`, so a default scan (LLM on) can hang. Found in the pilot; blocks v0.1.0.
- #30 v0.1.0 release checklist. Do not tag/publish until Jai chooses to release and the checklist is complete.
