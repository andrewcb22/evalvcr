# Security Policy

`evalvcr` is a local-first evaluation and deterministic VCR cassette testing
suite. By default, replay mode makes zero live network requests and scrubs
recorded secrets and PII before writing `.evalvcr.json` cassettes to disk.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `<0.2.0` | No |

## Reporting a Vulnerability

**Do not report security vulnerabilities in public GitHub issues.**

If you discover a security issue in `evalvcr` (for example, a secret-scrubbing
bypass, path traversal or host-header issue in `evalvcr serve`, CSV/HTML
injection in the Playground, or unsafe GitHub Action input handling), please
report it privately through GitHub Private Vulnerability Reporting:

- **GitHub Security Advisories:** https://github.com/evalvcr/evalvcr/security/advisories/new

Please include:
1. Affected package (`evalvcr`, `@evalvcr/scorers`, `@evalvcr/storage-neon`,
   `python/evalvcr`, `@evalvcr/playground`, or `action/`).
2. Minimal reproduction steps or sanitized payload.
3. Expected vs actual behavior and suggested remediation (if known).

## Response Timeline

- **Acknowledgment:** Within 48 hours
- **Triage & Assessment:** Within 5 business days
- **Fix & Advisory:** Critical issues targeted within 14 days

## Security Design Principles

- **Pre-disk Scrubbing:** 7-step deterministic ASCII scrubber redacts sensitive
  headers, PEM private keys, DB passwords in connection strings, API/Bearer
  tokens, US SSNs, Luhn-validated payment cards, and email addresses before
  cassette persistence and before computing interaction fingerprints.
- **No Telemetry or Forced Cloud:** Zero analytics, zero background uploads,
  and zero network calls during `replay` or `strict` runs.
- **Hardened Local & Browser UIs:** Both `@evalvcr/playground` (`connect-src 'none'`)
  and `evalvcr serve` (loopback `Host` validation + CSP + `X-Frame-Options: DENY`)
  enforce strict browser isolation.
- **Safe CI Action:** Uses standard `pull_request` workflows (never
  `pull_request_target`).
