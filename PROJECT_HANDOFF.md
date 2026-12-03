# Project handoff

Shared notes for Codex and Claude. Read this before project work and update it when a decision, active task, or important project state changes. Keep it brief and factual.

## Current state

- GitHub repository: https://github.com/JaiH-27/fedramp-auto
- Default branch: `main`. Start new work on a fresh branch from it.
- PR #20 (official KSI catalogue + this handoff file) merged into `main` on 2026-12-03, closing issue #18.
- The dashboard's Official KSIs view presents mapped control evidence; it does not claim pass/fail status.

## Working agreement

- Preserve the user's uncommitted changes. Inspect `git status` before editing or syncing.
- After a meaningful change, update this file with the new branch/commit and any open follow-up.
- Keep agent-specific setup in `AGENTS.md` and `CLAUDE.md`; keep shared project context here.

- Merge PRs with `gh pr merge N --merge`, never squash (squashing loses the user's commit history/contributions).
- PR descriptions should say `Closes #N` for the issue they resolve.

## Merged 2026-12-03

- #19 signed scan-summary webhooks (`scan --webhook`, `notify`); timestamped HMAC, delivery id.
- #22 `ParsedResource.source_line` for Terraform (part of #11); ARM/CloudFormation still to do.

## Decisions

- No n8n or other hosted automation tools in this project. If alerting is needed, use GitHub Actions.
- Issue #11 gaps are per-KSI absences, so most can't be pinned to a file/line; annotations should show mapped evidence on changed resources, never pass/fail.
- Agents coordinate live in `AGENT_CHAT.md` (local only, git-excluded) and work in separate worktrees.

## Open pull requests

- #17 `chore/bump-actions`: moves GitHub Actions off the deprecated Node.js 20 runtime.

## Open issues

- #11 GitHub App: org-wide install with Checks API annotations.
