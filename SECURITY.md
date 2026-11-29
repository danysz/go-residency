# Security Policy

## Supported Versions

Security updates are applied to the `main` branch and the latest `v0.x` release line.

| Version | Supported          |
| ------- | ------------------ |
| `main`  | :white_check_mark: |
| `< 0.1` | :x:                |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities privately via GitHub Security Advisories:

- **Report URL**: [https://github.com/danysz/go-residency/security/advisories/new](https://github.com/danysz/go-residency/security/advisories/new)

When submitting a report, please include:

- A clear description of the vulnerability and its potential impact
- Affected package(s) and version/commit
- Steps to reproduce or a minimal proof-of-concept
- Any suggested remediation, if known

You can expect an initial acknowledgment within 72 hours and regular updates as the issue is triaged and resolved.

## Security Scope

The following security-critical areas are explicitly in scope:

- **HMAC-SHA256 Authentication & Replay Protection (`hmacauth`)**: Request canonicalization, constant-time signature verification, replay-window enforcement, and body size bounds.
- **JWKS & JWT Verification (`auth`)**: Cryptographic signature verification, algorithm enforcement (rejecting `alg: "none"`), `Cache-Control` caching, key rotation handling, and `exp`/`nbf`/`iss`/`aud` claim validation.
- **Regional Boundary Middleware (`middleware`)**: Enforcement of `X-Expected-Region` vs. `X-Data-Region` and path-skip handling.
- **Discovery Plane HTTP Server & Client (`server`, `client`, `residency`)**: Input normalization, header/redirect handling, and error sanitization.
- **Zero-PII Enforcement**: Any condition where PII (emails, names, phone numbers, bearer tokens, or HMAC secrets) could be parsed, persisted, exposed in responses, or written to logs across `auth`, `server`, `store`, `client`, or `cmd/residency-server`.
