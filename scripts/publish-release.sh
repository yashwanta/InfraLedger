#!/usr/bin/env bash
# Publishes dist/release/ as the Gitea release for tag v$VERSION (release workflow ADR in docs/adr).
# Run by .gitea/workflows/release.yml only. Same file in every Trinetra repo.
#
# Needs: GITEA_TOKEN (the per-run Actions token, never a personal one),
#        GITEA_API (https://<host>/api/v1/repos/<owner>/<repo>), VERSION (X.Y.Z).
# Optional: RELEASE_TITLE (default "<repo> X.Y.Z").
# Uploads exactly the files listed in dist/release/SHA256SUMS.txt plus that file.
# The release is created as a draft, every upload is size-checked, and only then
# is it published, so a half-uploaded release is never visible. It never
# changes an existing release.
set -euo pipefail
: "${GITEA_TOKEN:?}" "${GITEA_API:?}" "${VERSION:?}"
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad VERSION" >&2; exit 2; }
tag="v$VERSION"
cd "$(dirname "$0")/.."
dir=dist/release
title=${RELEASE_TITLE:-"${GITEA_API##*/} $VERSION"}

# The token goes in a private header file, never on a command line or in the log.
umask 077
hdr=$(mktemp)
trap 'rm -f "$hdr"' EXIT
printf 'Authorization: token %s\n' "$GITEA_TOKEN" > "$hdr"
unset GITEA_TOKEN

api() { curl -fsS --retry 3 -H @"$hdr" "$@"; }

(cd "$dir" && sha256sum -c SHA256SUMS.txt)
mapfile -t files < <(awk '{print $2}' "$dir/SHA256SUMS.txt")
files+=(SHA256SUMS.txt)
# Nothing may be in dist/release that is not listed (catches a stray seed file).
extra=$(cd "$dir" && ls -A | grep -vxF -f <(printf '%s\n' "${files[@]}") || true)
[ -z "$extra" ] || { echo "unlisted files in $dir: $extra" >&2; exit 1; }
for f in "${files[@]}"; do
  [[ $f =~ ^[A-Za-z0-9._-]+$ && $f != *seed* ]] || { echo "refusing to upload $f" >&2; exit 1; }
done

if curl -fsS -o /dev/null -H @"$hdr" "$GITEA_API/releases/tags/$tag" 2>/dev/null; then
  echo "release $tag already exists; not changing it" >&2
  exit 1
fi

# Notes: this version's CHANGELOG section plus the checksums.
section=$(awk -v v="$VERSION" '
  /^## / { if (on) exit; on = (index($0, "## " v " ") == 1); next }
  on { print }' CHANGELOG.md)
[ -n "$section" ] || { echo "no CHANGELOG section for $VERSION" >&2; exit 1; }
notes="Unsigned pre-release: Windows SmartScreen will warn (\"More info\" > \"Run anyway\"). For internal use only.

$section

SHA-256
\`\`\`
$(cat "$dir/SHA256SUMS.txt")
\`\`\`"

body=$(jq -n --arg tag "$tag" --arg sha "$(git rev-parse HEAD)" --arg name "$title" --arg notes "$notes" \
  '{tag_name: $tag, target_commitish: $sha, name: $name, body: $notes, draft: true, prerelease: true}')
id=$(api -H 'Content-Type: application/json' -X POST "$GITEA_API/releases" -d "$body" | jq -r .id)
[[ $id =~ ^[0-9]+$ ]] || { echo "release was not created" >&2; exit 1; }
echo "draft release $tag created (id $id)"

for f in "${files[@]}"; do
  size=$(api -X POST "$GITEA_API/releases/$id/assets?name=$f" -F "attachment=@$dir/$f" | jq -r .size)
  want=$(stat -c %s "$dir/$f")
  [ "$size" = "$want" ] || { echo "upload of $f incomplete ($size of $want bytes); release left as draft" >&2; exit 1; }
  echo "uploaded $f ($size bytes)"
done

api -H 'Content-Type: application/json' -X PATCH "$GITEA_API/releases/$id" -d '{"draft": false}' > /dev/null
echo "published $tag: ${GITEA_API%/api/v1/repos/*}/${GITEA_API#*/api/v1/repos/}/releases/tag/$tag"
