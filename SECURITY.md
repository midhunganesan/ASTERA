# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` (`main`) | Yes |

## Reporting a Vulnerability

Please **do not** open public issues with exploit payloads against production systems or credentials.
Report suspected vulnerabilities privately to the repository maintainers with:

- Affected module/endpoint (`guard/`, `agent_module/`, `contracts/`, `static/`)
- Reproduction steps using synthetic fixtures
- Expected vs. observed security policy verdict

## Built-In Hardening Controls

- Constant-time API key / Bearer token authentication (`hmac.compare_digest`)
- Per-task ownership checks and admin-only approval resolution
- Strict workspace path normalization & allowlisting + single-SELECT SQL allowlisting
- Append-only SHA-256 hash-chained SQLite audit trail (`audit_events`)
- Secret redaction (JWT, API keys, PEM blocks, prose passwords, high-entropy tokens) prior to logging and persistence
- Strict Content-Security-Policy (`default-src 'self'`), request size caps, and rate limiting

