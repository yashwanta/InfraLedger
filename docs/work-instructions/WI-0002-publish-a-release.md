# WI-0002: Publish a release (Gitea release workflow)

**Purpose:** Publish version X.Y.Z on the repo's **Releases** page. Gitea builds and uploads it; nobody uploads files
by hand. See [ADR-0001](../adr/ADR-0001-release-workflow.md).

## Before you start (once)

1. **Organisation secret** (the owner, once for all repos): Gitea > **Trinetra** organisation > **Settings** > **Actions** >
   **Secrets** > **Add Secret**.
   - Name: `RELEASE_SEED_KEY`
   - Value: 64 hex characters (32 random bytes); a line break or spaces around it from pasting are ignored. Make it on your own PC and paste it straight into Gitea and
     the vault, never into chat, a file in a repo, or a ticket:
     ```powershell
     # Windows PowerShell (cryptographic random generator)
     $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
     Set-Clipboard -Value (-join ($b | ForEach-Object { $_.ToString('x2') })); 'Copied to clipboard'
     ```
     Or with OpenSSL / Git Bash: `openssl rand -hex 32`
2. **Protect release tags** (each repo): **Settings** > **Tags** > **New Rule**: tag `v*`, allowed: maintainers only.
3. `scripts/release-build.sh` is filled in for this app (the template version refuses on purpose).
4. Repo Actions are enabled and a runner is registered (WI-0001).

## Steps

1. **Claude** opens a release PR: in `CHANGELOG.md`, `## Unreleased` becomes `## X.Y.Z - YYYY-MM-DD`; STATUS updated.
2. **The owner** merges it and checks that CI on `main` is green.
3. **Claude** tags the merged commit and pushes only the tag:
   ```bash
   git switch main && git pull --ff-only
   git tag vX.Y.Z && git push origin vX.Y.Z
   ```
4. Repo > **Actions** > **release**: checks the tag, reruns all gates, builds, publishes.

## Check it worked

Repo > **Releases** > `vX.Y.Z`: marked pre-release, the notes show the CHANGELOG section and SHA-256 list, and the
files are exactly those in `SHA256SUMS.txt` plus `SHA256SUMS.txt`. No seed file.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `tag vX.Y.Z is not on main` | Tag the merged commit on `main`, not a branch commit. |
| `newest CHANGELOG section is …` | The release PR was not merged, or the version differs. Fix with a PR. |
| `RELEASE_SEED_KEY is missing or not 64 hex characters (got N characters after trimming)` | Set or correct the organisation secret (step 1). |
| `scripts/release-build.sh is not set up` | Fill in that script for the app, via a PR. |
| Upload failed, draft left behind | Delete the draft on the Releases page, fix via PR, then move the never-published tag: `git tag -f vX.Y.Z <merged sha> && git push -f origin vX.Y.Z`. |
| 401/403 when creating the release | The per-run token lacks write access: check repo **Settings > Actions** is enabled and the runner is not restricted to read-only tokens. |

## Notes

**Seed of a release** (to read an obfuscated crash trace). Type the key at a hidden prompt so it stays out of the
shell history:
```bash
read -rsp "RELEASE_SEED_KEY: " RELEASE_SEED_KEY; echo; export RELEASE_SEED_KEY
go -C tools run ./releaseseed <repo-name> X.Y.Z
unset RELEASE_SEED_KEY
```
Then: `garble -literals -seed=<seed> reverse ./cmd/<app> trace.txt`, run from the release's tag.
