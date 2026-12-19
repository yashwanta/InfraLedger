# Threat model

**Last reviewed:** (date)

## Assets

| Asset | Why it matters |
|-------|----------------|
| Release workflow (`release.yml`), its per-run token and the `RELEASE_SEED_KEY` organisation secret | Can publish releases that users will run; the key de-obfuscates every release |

## Trust boundaries

| Boundary | What crosses it | Controls |
|----------|-----------------|----------|
| `v*` tag push → Gitea runner → Releases ([ADR-0001](../adr/ADR-0001-release-workflow.md)) | Source at the tagged commit in; built files and notes out | Tag must be on `main` and match CHANGELOG; all gates rerun; actions pinned to SHAs; per-run token only; draft until every upload is size-checked; never overwrites a release; only files listed in SHA256SUMS uploaded, `*seed*` refused |

## Threats and mitigations

| Threat | Mitigation | Status |
|--------|------------|--------|
| Unreviewed code published as a release | Workflow refuses tags not on `main`; `main` changes only through merged PRs; `v*` tags protected | Mitigated |
| Seed key or seed leaks into the CI log | Key passed only to the build step, masked by Gitea, never echoed; derived seed masked before use; Makefile recipes containing the seed are silent | Mitigated |
| Seed file published with a release | `*.garble-seed.txt`, `bin/`, `dist/` gitignored; publish uploads only files listed in SHA256SUMS and refuses `*seed*` or unlisted files | Mitigated |
