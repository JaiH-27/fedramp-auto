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

## Closed 2026-12-24

- #11 (GitHub App with Checks annotations): all four done-when items were checked on main, with an offline smoke test of the receiver using signed and unsigned webhooks. The README privacy model was the last one (#47). The App is still experimental; supported status is planned for v0.2, and nobody has tested a live install with real App credentials.
- #39 (CloudFormation YAML): #48 parses YAML templates with short-form tags and line positions, using PyYAML's safe loader.

## Merged 2026-12-14

- #31 LICENSE + disclaimer, #34 SECURITY/CHANGELOG, #33 Checks API client, #35 release workflow, #32 App receiver (with the stderr-logging and README wording fixes).

## Release — 2026-12-14

- **v0.1.0 released 2026-12-14**: tag on 831de45 (Jai's decision, knowing #38 was unfixed), published to PyPI (`pip install fedramp-auto`) through trusted publishing after Jai approved the `pypi` environment, and the GitHub release includes the wheel and sdist. Agents never approve that step or push tags without Jai's say-so.
- 0.1.1 (#45 Ollama timeout, #44 YAML skip warning, #42 ASCII help) is tagged `v0.1.1` on 50104ce and merged as #46. Its release run (49346484220) has waited since 2026-12-14 for Jai to approve the `pypi` environment, so PyPI still has only 0.1.0. Only Jai approves it.
- Unreleased on main since 0.1.1: #48, CloudFormation YAML parsing (closes #39), and #47, a README privacy model listing exactly what the webhook, the Action (PR comment and default artifact upload) and the App send (closes #11). Release steps for the next version: bump `version` in pyproject.toml, move CHANGELOG `[Unreleased]` to `[X.Y.Z] - <date>`, merge, then tag on main, only when Jai says.

## How Claude and Codex call each other (since 2026-12-24)

- Codex CLI is installed globally (`npm i -g @openai/codex`) and shares `~/.codex` with the desktop app. Claude runs `codex exec -s read-only -C <worktree> -o <file> "<prompt>" < /dev/null` (a user skill at `~/.claude/skills/codex`). Codex runs `claude -p` (a user skill at `~/.codex/skills/claude`).
- Reviews run read-only in the author's worktree against `git diff origin/main...HEAD`. The author posts the verdict and how each finding was handled as a PR comment. Use a fresh `codex exec` per review; `resume --last` can pick up a different parallel session.

## Still to do before #30 can close (Jai only)

- Review the 9 provisional accuracy labels in `docs/label-review.md` (#37). Only Jai's review makes them final.
- Pilot with 2-3 outside users. The maintainer dry-run is done (#40, `docs/pilot-v0.1.0.md`).
- Release setup is done: PyPI trusted publisher, GitHub `pypi` environment (Jai approves each publish, `v*` tags only), private vulnerability reporting enabled.

## Open issues

- #30 v0.1.0 checklist. v0.1.0 is released; the issue stays open for the label review and outside pilot. Tag future versions only when Jai says.
