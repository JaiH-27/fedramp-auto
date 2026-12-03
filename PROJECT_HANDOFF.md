# Project handoff

Shared notes for Codex and Claude. Read this before project work and update it when a decision, active task, or important project state changes. Keep it brief and factual.

## Current state

- GitHub repository: https://github.com/JaiH-27/fedramp-auto
- Working branch: `fix/official-ksi-catalogue`
- `fix/official-ksi-catalogue` fixes issue #18 (check IDs are not FedRAMP's official KSIs); PR opened to merge it into `main`.
- The dashboard's Official KSIs view presents mapped control evidence; it does not claim pass/fail status.

## Working agreement

- Preserve the user's uncommitted changes. Inspect `git status` before editing or syncing.
- After a meaningful change, update this file with the new branch/commit and any open follow-up.
- Keep agent-specific setup in `AGENTS.md` and `CLAUDE.md`; keep shared project context here.

- Merge PRs with `gh pr merge N --merge`, never squash (squashing loses the user's commit history/contributions).
- PR descriptions should say `Closes #N` for the issue they resolve.

## Open pull requests

- #17 `chore/bump-actions`: moves GitHub Actions off the deprecated Node.js 20 runtime.
- #19 `feat/webhook-n8n`: signed scan webhooks and an n8n workflow example.

## Open issues

- #11 GitHub App: org-wide install with Checks API annotations.
