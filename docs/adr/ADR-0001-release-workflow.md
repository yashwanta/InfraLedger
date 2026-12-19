# ADR-0001: Gitea builds and publishes releases from a version tag

**Status:** Accepted (the owner, 2026-11-11, for every Trinetra repo)
**Date:** 2026-11-11

## Context

Releases were built on a developer machine and uploaded by hand on the Gitea **Releases** page. That needed downloads
from code-server, a manual upload, a per-release garble seed file kept in the vault, and possibly a personal Gitea
token on a shared machine. Releases should be effortless and the same for every Trinetra app.

## Decision

1. `.gitea/workflows/release.yml` (identical in every repo) runs when a tag `vX.Y.Z` is pushed. It:
   - refuses the tag unless it points at a commit **already on `main`** (reviewed and merged) and the newest
     `CHANGELOG.md` section is `X.Y.Z`;
   - runs **all CI gates** (`scripts/ci.sh all`) again;
   - runs the app's own `scripts/release-build.sh`, which puts only the files to publish in `dist/release/` with a
     `SHA256SUMS.txt` (the template version refuses until an app fills it in);
   - creates the release as a **draft**, uploads exactly the files in `SHA256SUMS.txt` plus that file, checks each
     size, then publishes it as a **pre-release** (`scripts/publish-release.sh`). It never changes an existing release.
2. **Token:** only Gitea's per-run Actions token (`secrets.GITEA_TOKEN`). No personal or long-lived token is created,
   stored or shared. On Gitea 1.22 this token can write to the repository that runs the job (it cannot be narrowed to
   releases only) and expires when the job ends.
3. **garble seed:** `seed = first 8 bytes of HMAC-SHA256(RELEASE_SEED_KEY, "trinetra-release-seed:<repo>:<X.Y.Z>")`,
   base64 without padding (`tools/releaseseed`). `RELEASE_SEED_KEY` is one **organisation Actions secret** (64 hex
   characters) that the owner sets once and keeps in the vault. It is passed only to the build step; Gitea masks it and the
   derived seed is masked before use. Seed files are never committed or uploaded (`bin/`, `dist/` and
   `*.garble-seed.txt` are gitignored; the publish step refuses unlisted or `*seed*` files).
4. **Flow:** Claude opens a release PR (CHANGELOG section, docs) → the owner merges it and checks CI → Claude pushes the tag
   `vX.Y.Z` on the merged `main` commit → the workflow publishes.
5. Pre-release while builds are unsigned. Signing in the workflow (cloud signing service) gets its own ADR.

## Alternatives considered

- **Personal or bot token on the code server**, release script run there: a long-lived secret on a shared machine;
  builds not from a clean runner. Rejected.
- **Seed derived from the commit SHA:** no secret needed, but anyone who learns the commit can de-obfuscate. Rejected
  in favour of the organisation secret.
- **Random seed per build kept in the vault:** a file to store for every release. Rejected.

## Consequences

- Releases are built by CI from merged code only, with the same gates as every PR.
- The seed of any release can be recomputed from the vault key + repo + version (WI-0002).
- Losing `RELEASE_SEED_KEY` means old crash traces can no longer be de-obfuscated; leaking it means old and new
  release seeds are known (obfuscation weakened, nothing else). Rotate by setting a new secret; old seeds need the old
  key, so keep old keys in the vault with the date they were retired.
- Anyone with write access can push a `v*` tag, but only code already on `main` is released and every release is tied
  to a visible tag and workflow run. Protect `v*` tags (WI-0002) so only maintainers can create them.
