# KB-0002: MFA setup showed a long code instead of a QR code

## Symptom

When turning on authenticator MFA, InfraLedger showed only a long setup key (for example
`ABCD2EFGH...`) and no QR code to scan.

## Cause

Builds before December 18, 2026 had no QR code on the MFA screens. The server already returned the
`otpauth://` URI, but the UI only displayed the base32 key.

## Fix

Update to a build that includes `web/src/MfaSetupKey.tsx` (ADR-0002). The MFA screen then shows a QR
code. Scan it with Microsoft Authenticator, Google Authenticator, 1Password or Bitwarden, then type the
six-digit code to confirm.

On an older build, or if the QR code doesn't appear, add the key by hand:

| App | Steps |
|---|---|
| Microsoft Authenticator | + → Other account → Or enter code manually → name `InfraLedger`, secret key = the setup key |
| Google Authenticator | + → Enter a setup key → name `InfraLedger`, key = the setup key, Time based |

## Notes

- The QR code holds the MFA secret. Don't screenshot it, share it or leave it on screen. If someone saw
  it, disable MFA and enable it again to get a new key.
- If the code is rejected, set the phone's clock to automatic: TOTP codes depend on the time.
- The QR code is drawn in the browser; nothing is sent to a QR service.
- Checked on 2026-12-18.
