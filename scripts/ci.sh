#!/usr/bin/env bash
# CI security gates. CI and developers run the same commands, so any failure can be
# reproduced locally. Checks skip themselves when a repo has no Go module (go.mod)
# or no web app (web/package.json).
# Usage: scripts/ci.sh <check>... | all        See docs/work-instructions/WI-0001.
set -euo pipefail

# Pinned tools. staticcheck, govulncheck and gitleaks are pinned with checksums in
# tools/go.mod. Trivy and uv downloads are checked against the release SHA-256.
# New tool versions must be at least 7 days old.
SEMGREP_VERSION=1.178.0
TRIVY_VERSION=0.75.0
UV_VERSION=0.12.17

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="${CI_TOOLS:-${XDG_CACHE_HOME:-$HOME/.cache}/trinetra-ci-tools}"
OUT="${CI_OUT:-$ROOT/ci-out}"
cd "$ROOT"

log()  { printf '\n==> %s\n' "$*"; }
skip() { printf '\n--  %s (skipped: %s)\n' "$1" "$2"; }
has_go()  { [[ -f go.mod ]]; }
has_web() { [[ -f web/package.json ]]; }
# Pinned tools come from tools/go.mod. Repos without a root go.mod (docs-only,
# scripts-only) run them from tools/ instead, where -modfile is not needed.
gotool()  {
  if has_go; then go tool -modfile="$ROOT/tools/go.mod" "$@"
  else (cd "$ROOT/tools" && go tool "$@"); fi
}

trivy_bin() {
  local dir="$TOOLS/trivy-$TRIVY_VERSION" tgz="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
  if [[ ! -x "$dir/trivy" ]]; then
    mkdir -p "$dir"
    local base="https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION"
    curl -fsSL -o "$dir/$tgz" "$base/$tgz"
    curl -fsSL -o "$dir/checksums.txt" "$base/trivy_${TRIVY_VERSION}_checksums.txt"
    (cd "$dir" && grep " $tgz\$" checksums.txt | sha256sum -c - >&2)
    tar -xzf "$dir/$tgz" -C "$dir" trivy && rm "$dir/$tgz"
  fi
  echo "$dir/trivy"
}
trivy() { "$(trivy_bin)" --cache-dir "$TOOLS/trivy-cache" "$@"; }

uv_bin() {
  local dir="$TOOLS/uv-$UV_VERSION" tgz="uv-x86_64-unknown-linux-gnu.tar.gz"
  if [[ ! -x "$dir/uv" ]]; then
    mkdir -p "$dir"
    local base="https://github.com/astral-sh/uv/releases/download/$UV_VERSION"
    curl -fsSL -o "$dir/$tgz" "$base/$tgz"
    curl -fsSL -o "$dir/$tgz.sha256" "$base/$tgz.sha256"
    (cd "$dir" && sha256sum -c "$tgz.sha256" >&2)
    tar -xzf "$dir/$tgz" -C "$dir" --strip-components=1 && rm "$dir/$tgz"
  fi
  echo "$dir/uv"
}
semgrep() {
  UV_CACHE_DIR="$TOOLS/uv-cache" UV_TOOL_DIR="$TOOLS/uv-tools" \
    "$(uv_bin)" tool run --from "semgrep==$SEMGREP_VERSION" semgrep "$@"
}

SKIP_DIRS=(--skip-dirs web/node_modules --skip-dirs web/.next --skip-dirs web/dist --skip-dirs tools --skip-dirs .claude)

check_go_lint() {
  has_go || { skip go-lint "no go.mod"; return 0; }
  log "gofmt"
  local bad; bad="$(git ls-files -z '*.go' | xargs -0 -r gofmt -l)"
  if [[ -n "$bad" ]]; then echo "Not gofmt-formatted:"; echo "$bad"; return 1; fi
  log "go vet";      go vet ./...
  log "staticcheck"; gotool staticcheck ./...
  log "go mod verify / tidy"; go mod verify; go mod tidy -diff
}

check_go_test() {
  has_go || { skip go-test "no go.mod"; return 0; }
  log "go test"; go test -count=1 ./...
}

check_web() (
  has_web || { skip web "no web/package.json"; exit 0; }
  cd web
  log "npm ci (install scripts disabled)"; npm ci --ignore-scripts --no-audit --no-fund
  log "lint";      npm run --if-present lint
  log "typecheck"; npm run --if-present typecheck
  log "test";      npm run --if-present test
  log "build";     npm run --if-present build
)

check_sca() {
  if has_go; then log "govulncheck (fails on vulnerabilities the code can reach)"; gotool govulncheck ./...; fi
  if has_web; then log "npm audit (production dependencies)"; (cd web && npm audit --omit=dev --audit-level=high); fi
  log "trivy fs: dependency vulnerabilities (HIGH/CRITICAL with a fix)"
  trivy fs --quiet --exit-code 1 --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed "${SKIP_DIRS[@]}" .
}

check_sast() {
  log "semgrep"
  semgrep scan --metrics=off --error --quiet \
    --config p/default --config p/golang --config p/typescript --config p/secrets \
    --exclude web/node_modules --exclude web/.next --exclude web/dist --exclude tools
}

check_secrets() { log "gitleaks (full history)"; gotool gitleaks git --redact --no-banner "$ROOT"; }

check_iac() {
  log "trivy config: Dockerfiles, Compose and other IaC (MEDIUM and above)"
  trivy config --quiet --exit-code 1 --severity MEDIUM,HIGH,CRITICAL "${SKIP_DIRS[@]}" .
}

check_sbom() {
  mkdir -p "$OUT"
  log "SBOM (CycloneDX) -> $OUT/sbom-source.cdx.json"
  trivy fs --quiet --format cyclonedx --output "$OUT/sbom-source.cdx.json" "${SKIP_DIRS[@]}" .
}

ALL=(go_lint go_test web sca sast secrets iac sbom)
if [[ $# -eq 0 ]]; then echo "usage: $0 <check>...|all"; echo "checks: ${ALL[*]//_/-}"; exit 2; fi
case "$1" in
  all) for c in "${ALL[@]}"; do "check_$c"; done ;;
  *)   for c in "$@"; do "check_${c//-/_}"; done ;;
esac
log "all requested checks passed"
