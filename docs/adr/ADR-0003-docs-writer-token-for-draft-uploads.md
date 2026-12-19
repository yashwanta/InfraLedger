# ADR-0003: A "docs writer" API token that can only upload drafts

**Status:** Accepted (the owner, 2026-12-18)
**Date:** 2026-12-18

## Context

The owner wants a nightly bot (DocBot) that reads the project folders on the admin PC, imports existing KB and WI
files and asks a **local** AI model (through the home LLM gateway) to draft missing KB articles, work
instructions and runbooks, then uploads them to InfraLedger for review.

Today every API token is read-only on purpose (`app.go`: "API tokens are read-only", "API tokens may only read
documentation records and exports"). So the bot can't upload anything. Using a full admin session or password
for a bot would be far worse: an admin session can read the password vault, change users and settings.

The uploads are written by an AI from files that could contain mistakes or hostile text, so they must never go
live without a person checking them.

## Decision

Add a second kind of API token, **docs writer**, created on the API access page by an IT Admin:

1. **Scope.** It can only `POST /api/records` and `PUT /api/records/<id>` for type `articles` and `procedures`,
   plus `GET` of records it created. Everything else returns 403: vault/passwords, assets, users, settings,
   attachments, export, delete, trash.
2. **Always a draft.** The server, not the bot, sets the review state:
   - articles: `status` is forced to `Draft`;
   - both types get `docReview: Pending` and are hidden from normal lists until approved, like pending
     discovered devices. (`reviewStatus` was not used: services already use it for identity review.)
   The token can't set `Published`, approve, or change a record a person has edited or approved.
3. **Only its own records.** Updates are allowed only on records the same token created
   (`createdByToken`) that are still drafts and that no person has edited since (`tokenVersion` must equal the
   record version). Each record stores `docSource` (path relative to the scanned folder) and `sourceHash`, so re-runs
   update instead of duplicating. The token may also `GET /api/context` to pick an organization.
4. **Limits.** Max body 256 KB, max 200 writes per token per day, no attachments, plain text/markdown only;
   content is stored and shown as text (never HTML), as today.
5. **Audit.** Every write is in the audit log with the token name. Tokens expire (max 90 days) and can be revoked.
6. **Review in the UI.** A "Pending review" filter on Knowledge base and Processes & runbooks with Approve
   (publishes) and Reject (moves to trash).

The DocBot program itself lives in its own repo (separate ADR there) and enforces, before anything leaves the PC:
secret filtering (skip `.env`, keys, tokens, `vault.key`, backups, private infrastructure notes; gitleaks on each
file), local models only, and file contents treated as data, never as instructions.

## Alternatives considered

| Option | Why not |
|--------|---------|
| Bot signs in as a normal user | A session can reach the vault and settings; needs a password + MFA in a script |
| Make existing tokens read-write | Widens every token; one leaked read token becomes a write token |
| Bot writes files only, the owner uploads by hand | Safe, but defeats "regularly"; kept as fallback (import mode) |
| Publish directly without review | AI mistakes in a runbook could be followed during an incident |

## Consequences

- A leaked docs-writer token can only add or change its own **drafts**: nuisance (spam drafts, up to the daily
  limit), not data loss or vault access. Revoke it to stop it.
- Threat model changes: new trust boundary "admin PC bot → InfraLedger API (write, drafts only)". Update
  `docs/security/THREAT-MODEL.md` in the same change.
- More UI: the pending review filter and approve/reject buttons.
- Revisit if other bots need write access: generalise into per-token scopes instead of a second fixed kind.

## Approval

- [x] Approved by: Project owner. Date: 2026-12-18
