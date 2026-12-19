# WI-0003: Create a docs writer token and review uploaded drafts

**Purpose:** Let an automated tool (DocBot) upload KB articles and runbooks as drafts, and approve or reject
them. Background and limits: [ADR-0003](../adr/ADR-0003-docs-writer-token-for-draft-uploads.md).

## Before you start

- You are signed in to InfraLedger as an **IT Admin** with MFA.
- Decide which organization the drafts belong to (the tool asks for it).

## Steps

### Create the token

1. **Setup → API access → Manage API tokens → New token.**
2. Name: `DocBot`. Token type: **Docs writer: upload KB and runbook drafts for review only**.
3. Copy the token once. It is shown only now and is stored hashed. Put it straight into the tool's secret
   store (for DocBot: `docbot -set-secret infraledger-token`) or your password manager. Never paste it in
   chat, email, a file in a repo, or a script.
4. The token expires after 90 days. Create a new one before then and revoke the old one.

### Review drafts

1. Open **Knowledge base** or **Processes & runbooks**. Drafts appear in **Pending review** at the top. They
   are hidden from the normal list and from search until approved.
2. Click a draft's name to open it. Check facts, commands, IP addresses and steps; edit if needed.
   Once you edit it, the tool can no longer overwrite it.
3. **Approve** publishes it (articles become `Published`). **Reject** moves it to Trash.

## Check it worked

- The token list shows `Docs writer (drafts only)` next to the token.
- The audit log shows `docs_writer_create` / `docs_writer_update` with the token name for each upload, and
  `docs_draft_approved` for each approval.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| Tool gets 403 "can only upload knowledge base and runbook drafts" | Expected for anything else; check the tool only calls `/api/records` and `/api/context` |
| Tool gets 409 on update | A person edited or approved that record; the tool must leave it alone |
| Tool gets 429 | 200 uploads a day per token reached; it resumes the next day |
| Token type choice missing | Only IT Admins can create docs writer tokens |

## Notes

- To stop the tool at once, revoke its token (Setup → API access → Revoke).
- Changing your password revokes all your API tokens, including this one.
