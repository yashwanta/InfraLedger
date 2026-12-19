# KB-0001: Security baseline every Trinetra repo follows

**Applies to:** all code in this repository. Changing a rule here needs an ADR.

## Non-negotiable: no backdoors, no unattended access

- No hidden accounts, master passwords, hardcoded credentials or default passwords.
- No debug, test or "maintenance" endpoints or flags that skip authentication in a
  release build. Test-only code lives in `_test.go` files or behind a build tag that
  is never set for releases.
- No remote command execution, remote shell, remote update, telemetry or "phone home"
  unless an approved ADR says what it does, who can trigger it, how it is
  authenticated and how the user can see and turn it off.
- Licence checks may limit features. They must never delete data, run remote
  commands or open a connection the user can't see.
- Anything that touches other machines (migration, backup, repair tools) runs only
  when a person starts it, shows what it will do first, and logs what it did.

## Defaults for code

| Area | Rule |
|------|------|
| Access | Deny by default. Every endpoint requires authentication unless it is listed as public in the threat model. Authorization is checked on the server for every request. |
| Input | Validate on the server. SQL uses bind parameters only. Output is encoded for its context. |
| Secrets | Read from files or the OS secret store, never from code, the repo, command lines or logs. |
| Crypto | Standard library or a well-known library only. No home-made crypto. TLS 1.2+. |
| Network | Listen on `127.0.0.1` unless a public listener is required and documented. |
| Errors | Users see a short message; details go to the server log without secrets or personal data. |
| Logging | Log sign-ins, failures, permission changes and admin actions. |
| HTTP | Security headers (CSP, HSTS, X-Content-Type-Options, frame-ancestors), secure HttpOnly SameSite cookies, CSRF protection. |
| Dependencies | Keep them few. Each new one is mentioned in the commit and must pass the SCA gate. Versions at least 7 days old. |

## Enforcement

`scripts/ci.sh` runs on every push ([WI-0001](../work-instructions/WI-0001-run-security-checks.md)):
gitleaks (secrets), govulncheck, npm audit and Trivy (vulnerable dependencies),
Semgrep (code patterns), Trivy config (Docker/IaC), plus build, lint and tests.
Locally, the global gitleaks pre-commit hook blocks secrets before they are committed.

## Standards

Findings and reviews map to OWASP ASVS / Top 10 and NIST CSF / SP 800-53.
