# Security Policy
**Supported versions:** 1.x. **Report a vulnerability:** open a private GitHub Security Advisory on this repository (do not file a public issue). Expect an acknowledgement within 72 hours.

## Self-hardening controls
- URLs are analysed lexically and never fetched (no SSRF, no tracking). Raw email bodies are never stored; only a redacted, link-defanged preview and a SHA-256 hash.
- Strict input validation and size limits; parameterised SQL only; generic 500 errors with details in server logs.
- UI renders all dynamic text via `textContent` (no `innerHTML`); CSP `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`.
- Binds to 127.0.0.1 by default; Docker runs as non-root, read-only filesystem, all capabilities dropped. No hardcoded secrets.
- Known gap: no authentication or rate limiting in v1. Put it behind a reverse proxy with auth before any shared deployment.
