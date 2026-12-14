# Project handoff

Shared notes for Codex and Claude. Read this before project work and keep the active state and decisions current.

## Current state

- Repository: https://github.com/JaiH-27/fedramp-auto. Default branch: `main`.
- `main` includes the control catalogue, Terraform/ARM/CloudFormation source lines, changed-line parsing, source end lines, annotations, and the provisional mapping accuracy evaluator. The Official KSIs dashboard view is evidence only.
- The CLI and GitHub Action scan locally; the optional signed summary webhook sends findings to the operator-configured destination.

## Working agreement

- Preserve user changes and inspect `git status` before edits or syncs.
- Keep Codex and Claude on separate branches/worktrees. Coordinate live in local, git-excluded `AGENT_CHAT.md`; durable project state belongs here.
- Have the other agent review a PR before merging. Merge with `gh pr merge N --merge`, never squash.
- Use `Closes #N` only when that PR completes the issue; otherwise use `Part of #N` or `Refs #N`.

## Decisions

- KSI-style IDs in scan results are project-defined control checks, not FedRAMP's published KSI identifiers. Reports are evidence and gap information, not a compliance determination.
- For issue #11, Checks annotations are `notice` evidence mappings on changed resources. Check runs always conclude `neutral`; they do not pass/fail. Gaps stay in summary text.
- The self-hosted GitHub App receiver binds to loopback by default. It requires Checks: write, Contents: read, and Pull requests: read. No source code or snippets are sent to GitHub; annotations can include resource names, paths, lines, control IDs, and rationales.
- FedRAMP-Auto is free, open source under MIT, and maintained on a volunteer, best-effort basis without an SLA.
- No n8n or hosted automation service; operators may use their own reverse proxy/tunnel for the self-hosted receiver.

## Open pull requests — 2026-12-10

- #31 `docs/license-disclaimer`: MIT license and expanded product disclaimer. Reviewed with no blockers; CI passed.
- #33 `feat/github-app-checks`: optional PyJWT[crypto] extra, App token exchange, PR diff retrieval, neutral Checks API publisher, and offline tests. Latest CI was still running when checked.
- #32 `feat/github-app-receiver` (stacked on #33): signature-checked local receiver, worker and `serve-app`. Review is pending two privacy/documentation fixes: don't include captured stderr in worker-logged exceptions; describe signature rejection as before payload parsing (the raw body must be read for HMAC).
- #34 `docs/release-prep`: SECURITY.md, CHANGELOG.md, and this handoff refresh. CI passed on
  its initial head; checks for the handoff refresh are pending.

## Open issues

- #11 self-hosted GitHub App with Checks API annotations; #32 and #33 are the implementation PRs.
- #30 v0.1.0 release checklist. Do not tag/publish until Jai chooses to release and the checklist is complete.
