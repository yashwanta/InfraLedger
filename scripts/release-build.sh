#!/usr/bin/env bash
# App-specific part of the release workflow (docs/adr/ADR-0001-release-workflow.md).
# Called by .gitea/workflows/release.yml after all CI gates passed, with
# VERSION (X.Y.Z) and SEED (garble seed, already masked in the log) set.
#
# It must:
#   - build the release (obfuscate Go binaries with: garble -literals -seed="$SEED" build ...);
#   - put ONLY the files to publish into dist/release/;
#   - write dist/release/SHA256SUMS.txt listing exactly those files;
#   - never print SEED and never copy a *seed* file into dist/release/.
# Optional: echo "RELEASE_TITLE=<App name> $VERSION" >> "$GITHUB_ENV"
#
# Example (from trinetra-patchsentinel):
#   SEED="$SEED" make VERSION="$VERSION" web windows
#   rm -rf dist/release && mkdir -p dist/release
#   cp bin/MyApp.exe dist/release/
#   (cd dist/release && sha256sum MyApp.exe > SHA256SUMS.txt)
set -euo pipefail
: "${VERSION:?}" "${SEED:?}"
echo "scripts/release-build.sh is not set up for this repo yet: nothing is released." >&2
echo "Fill it in (see the comments at the top), then push the tag again." >&2
exit 1
