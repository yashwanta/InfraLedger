# ADR-0002: Draw the MFA setup QR code with a small built-in encoder

**Status:** Proposed
**Date:** 2026-12-18

## Context

Setting up authenticator MFA showed only the base32 setup key, so users had to type a long code into
their phone. Authenticator apps expect a QR code of the `otpauth://totp/...` URI, which the server already
returns from `POST /api/mfa/start` (`uri`). The QR code contains the MFA secret, so it must not leave the
browser, and the project rules ask for as few dependencies as possible.

## Decision

Add `web/src/qr.ts`, a small QR encoder (byte mode, error correction level M, versions 1–10, up to 213
bytes, about 230 lines, no dependencies). The new `MfaSetupKey` component draws the code as inline SVG
next to the setup key on both MFA screens (account settings and the "MFA required" screen). The setup
key stays visible for manual entry. If the URI is missing, isn't an `otpauth://totp/` URI or is too long,
only the key is shown.

Correctness was checked by decoding 27 generated codes (every version boundary 1–10, real-length
otpauth URIs, UTF-8 text) with an independent reader, zxing-cpp, outside the repo. `tests/qr.test.mjs`
pins one verified matrix and checks the structure (finder and timing patterns, format information = level M).

## Alternatives considered

| Option | Why not |
|--------|---------|
| npm QR library (e.g. `qrcode`) | New runtime dependency and supply-chain surface for a small, stable algorithm. Needs SCA review on every update |
| Go library on the server, returning an image | New Go dependency; the server would render and send a second copy of the secret |
| External QR service or API | Would send the MFA secret to a third party. Not acceptable |
| Keep the text key only | Works, but is slow and error-prone to type on a phone |

## Consequences

- No new dependency; the secret is drawn only in the user's browser.
- We maintain about 230 lines of encoder code. The QR format is frozen, so changes are unlikely.
- Limited to 213 bytes (version 10). An otpauth URI with a very long account email could exceed it; the UI then falls back to the setup key.
- Revisit if QR codes are needed elsewhere with larger content (raise `MAX_VERSION` and extend the two tables).

## Approval

- [ ] Approved by: Project owner. Date:
