# ${REPO_NAME} Documentation

**Current state, next steps and how to run things:** [STATUS.md](STATUS.md)

- **Knowledge Base (KB)** — `docs/kb/`: facts, decisions, and fixes for problems we've hit. One topic per article.
- **Work Instructions (WI)** — `docs/work-instructions/`: step-by-step procedures you can follow to repeat a task.
- **Architecture Decision Records (ADR)** — `docs/adr/`: architectural choices. A `Proposed` ADR needs approval.
- **Security** — `docs/security/`: the threat model. Review it when a trust boundary changes.
- **Templates** — `docs/_templates/`: copy these for new articles.

New articles take the next number (`KB-NNNN-short-title.md`) and get a line in the index below.

## Knowledge Base

| ID | Title |
|----|-------|
| [KB-0001](kb/KB-0001-security-baseline.md) | Security baseline every Trinetra repo follows |
| [KB-0002](kb/KB-0002-mfa-setup-qr-code.md) | MFA setup showed a long code instead of a QR code |

## Work Instructions

| ID | Title |
|----|-------|
| [WI-0001](work-instructions/WI-0001-run-security-checks.md) | Run the security checks locally and enable CI on Gitea |
| [WI-0002](work-instructions/WI-0002-publish-a-release.md) | Publish a release (Gitea release workflow) |
| [WI-0003](work-instructions/WI-0003-docs-writer-token-and-draft-review.md) | Create a docs writer token and review uploaded drafts |

## Architecture Decision Records

| ID | Title | Status |
|----|-------|--------|
| [ADR-0001](adr/ADR-0001-release-workflow.md) | Gitea builds and publishes releases from a version tag | Accepted |
| [ADR-0002](adr/ADR-0002-mfa-qr-code-built-in-encoder.md) | Draw the MFA setup QR code with a small built-in encoder | Proposed |
| [ADR-0003](adr/ADR-0003-docs-writer-token-for-draft-uploads.md) | A "docs writer" API token that can only upload drafts | Accepted |

## Security

- [Threat model](security/THREAT-MODEL.md)
