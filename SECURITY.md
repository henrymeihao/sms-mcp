# Security Policy

## Supported Versions

Security fixes are applied to the latest `0.x` release on the `main` branch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/henrymeihao/sms-mcp/security/advisories/new

Include reproduction steps, affected endpoints or files, and any suggested mitigation. We aim to acknowledge reports within 72 hours.

## Security Architecture & Deployment Requirements

- **Strict Read-Only MCP Surface**: All 5 MCP tools are read-only (`sms:read`). The Worker cannot send, modify, or delete SMS messages.
- **Dual Independent Secrets**: `OWNER_LOGIN_SECRET` (OAuth consent) and `INGEST_SECRET` (`/ingest` & `/ingest/batch`) must each be 32–256 characters of high-entropy randomness (`openssl rand -hex 32`) and **must be distinct**. Identical secrets fail closed with HTTP `503`.
- **OAuth 2.1 + PKCE S256 + Strict DCR**: Dynamic client registration validates payload size, `client_name`, and `redirect_uris` against `ALLOWED_REDIRECT_ORIGINS` before writing to KV. Consent handles are single-use and consumed before secret verification.
- **Emergency Token Revocation (`AUTH_EPOCH`)**: Incrementing `AUTH_EPOCH` (e.g. `"1"` -> `"2"`) immediately invalidates all issued access tokens (`401 invalid_token`) and revokes grants on refresh (`invalid_grant`).
- **OTP Defense-in-Depth**: One-time verification codes (Chinese, Traditional Chinese, English, WebOTP, and bilingual bank 3DS OTPs) are filtered both on ingest and at read time when `FILTER_OTP` is not `'false'`.
- **Untrusted SMS Data Isolation**: Invisible Unicode tags, BiDi overrides, zero-width characters, and ANSI/control sequences are stripped on ingest and read. Every tool response carries `untrusted_content: true` and explicit data-only handling instructions.
- **Local Sync Safety**: Local macOS/iPhone sync scripts copy SQLite snapshots into `0700` temp directories with signal/exit cleanup, open with `PRAGMA query_only = ON`, mask phone numbers in logs, and require HTTPS for non-loopback endpoints.
