# ${REPO_NAME} status

**As of:** 2026-12-19. Update this page when something below changes.

## Done

| Commit | What |
|--------|------|
| (initial) | Repository created from the Trinetra template |
| this change | Docs writer API tokens and draft review (ADR-0003, WI-0003, threat model, `docswriter.go`, `DraftReview.tsx`, tests) |
| 324a757 | MFA setup shows a QR code (built-in encoder `web/src/qr.ts`, `MfaSetupKey.tsx`, tests `tests/qr.test.mjs`); ADR-0002 (Proposed), KB-0002 |

## Next

1. Approve or reject ADR-0002 (built-in QR encoder).
2. Build DocBot (separate repo) that uses the docs writer token (ADR-0003).
3. Update Go to 1.27.5 and `golang.org/x/net` to 0.64.0 (govulncheck GO-2026-7052, found 2026-12-18; not caused by this change).
4. `scripts/ci.sh sast` cannot run on Windows (Linux-only uv/semgrep binary); run it in CI or on Linux.

## How to run

(Fill in once there is something to run. Link the WI that covers it.)
