# WI-0001: Run the security checks locally and enable CI on Gitea

**Purpose:** Run the same gates CI runs before you push, and make sure CI runs on every push.

## Before you start

- Go (version in `tools/go.mod`), `git`, `curl` and `sha256sum` installed. Node.js 22+ if the repo has `web/`.
- Run commands from the repo root. The first run downloads Trivy, uv and Semgrep into
  `~/.cache/trinetra-ci-tools`, checking each against its published SHA-256.

## Steps

1. Run everything:
   ```bash
   scripts/ci.sh all
   ```
   Or single checks, for example `scripts/ci.sh secrets sast`.
2. Enable CI on Gitea: repo **Settings > Repository > Enable Repository Actions**.
   A runner must be registered for the org or instance.
3. Protect `main`: **Settings > Branches > Add rule** for `main`, untick
   **Enable force push**, and keep deletion blocked.

| Check | What it runs |
|-------|--------------|
| `go-lint` | gofmt, go vet, staticcheck, go mod verify/tidy (skipped without go.mod) |
| `go-test` | go test ./... (skipped without go.mod) |
| `web` | npm ci (no install scripts), lint, typecheck, test, build (skipped without web/) |
| `sca` | govulncheck, npm audit, Trivy dependency scan |
| `sast` | Semgrep default, Go, TypeScript and secrets rules |
| `secrets` | gitleaks over the full git history |
| `iac` | Trivy config scan (Dockerfiles, Compose) |
| `sbom` | CycloneDX SBOM in `ci-out/` |

## Check it worked

The last line is `all requested checks passed`. On Gitea, the commit shows a green tick.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| A finding is a false positive | Add a reviewed exception with a comment saying why (`.gitleaksignore`, or `// nosemgrep: rule-id`) and list it in a KB article. Never disable a whole check. |
| `export data version` error from staticcheck | The Go toolchain is newer than the tools in `tools/go.mod`; update `golang.org/x/tools` there. |
