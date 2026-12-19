# Threat model

**Last reviewed:** 2026-12-19

## Assets

| Asset | Why it matters |
|-------|----------------|
| Release workflow (`release.yml`), its per-run token and the `RELEASE_SEED_KEY` organisation secret | Can publish releases that users will run; the key de-obfuscates every release |
| Docs writer API tokens ([ADR-0003](../adr/ADR-0003-docs-writer-token-for-draft-uploads.md)) | Let an automated tool add KB and runbook drafts |
| Published KB articles and runbooks | People follow runbooks during incidents; a wrong step can cause damage |

## Trust boundaries

| Boundary | What crosses it | Controls |
|----------|-----------------|----------|
| `v*` tag push → Gitea runner → Releases ([ADR-0001](../adr/ADR-0001-release-workflow.md)) | Source at the tagged commit in; built files and notes out | Tag must be on `main` and match CHANGELOG; all gates rerun; actions pinned to SHAs; per-run token only; draft until every upload is size-checked; never overwrites a release; only files listed in SHA256SUMS uploaded, `*seed*` refused |

| Automated tool (DocBot) → `POST/PUT /api/records` with a docs writer token ([ADR-0003](../adr/ADR-0003-docs-writer-token-for-draft-uploads.md)) | AI-drafted articles and runbooks in; the tool's own drafts and the organization list out | Token created only by an IT Admin, hashed, 90-day expiry, revocable; only `articles`/`procedures`; server forces Draft + `docReview: Pending`; updates only to its own drafts that no person has edited (`tokenVersion`); no approve, delete, export, vault, settings or other records; 256 KB body and 200 writes/day; every write audited with the token name; drafts hidden from normal lists until a person approves |

## Threats and mitigations

| Threat | Mitigation | Status |
|--------|------------|--------|
| Unreviewed code published as a release | Workflow refuses tags not on `main`; `main` changes only through merged PRs; `v*` tags protected | Mitigated |
| Seed key or seed leaks into the CI log | Key passed only to the build step, masked by Gitea, never echoed; derived seed masked before use; Makefile recipes containing the seed are silent | Mitigated |
| Docs writer token leaks | Attacker can only add or change that token's pending drafts (up to 200 a day). No reads of other records, no vault, no publishing. Revoke the token on the API access page | Mitigated |
| AI draft contains wrong or harmful steps, or text planted in a source file (prompt injection) | Drafts are never live until a person approves them; the review panel warns to check each draft; content is stored and shown as text, never HTML | Mitigated (relies on review) |
| Token overwrites a document a person reviewed | Updates refused (409) once a person edits or approves the record | Mitigated |
| Seed file published with a release | `*.garble-seed.txt`, `bin/`, `dist/` gitignored; publish uploads only files listed in SHA256SUMS and refuses `*seed*` or unlisted files | Mitigated |
