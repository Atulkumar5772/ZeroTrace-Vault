# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅ Yes    |

## Reporting a vulnerability

Please **do not open a public GitHub issue** for security vulnerabilities.

Report privately by email to **atulchoudhary181005@gmail.com** with:

- A clear description of the issue and its impact
- Steps to reproduce (proof-of-concept or minimal test case if possible)
- Affected component (`backend/src`, `frontend/public`, `cli/`, Docker image)
- Any suggested fix or mitigation

You can expect an acknowledgement within **48 hours** and a status update within **7 days**. Please give a reasonable disclosure window (typically 90 days) before publishing details.

## Scope

In scope:

- Zero-knowledge violations: server learning plaintext, keys, or decryption material
- Burn-on-read bypasses: reading a secret more than once, race conditions, or resurrection after expiry
- Cryptographic flaws in `frontend/public/crypto.js` or `cli/zerotrace-cli.js`
- Authentication/authorization, CORS, CSP, header, or rate-limit bypasses
- OOM / resource-exhaustion issues in the in-memory vault store or rate limiter
- Container hardening issues in `Dockerfile` / `docker-compose.yml`
- XSS, HTML injection, or key leakage into server logs, history, or `Referer` headers

Out of scope:

- Denial of service against infrastructure you do not own or operate
- Vulnerabilities in third-party dependencies without a practical exploit path (still welcome as a report)
- Missing hardening on a reverse proxy / TLS terminator that you control
- Social engineering or physical access
- Secrets pasted into a third-party chat that remains readable before the link is burned

## Security model (what the server can and cannot see)

**Server receives and stores (in RAM only):**

- AES-GCM ciphertext (Base64URL), 96-bit IV, ciphertext length, timestamps
- Random UUID v4 secret ID, client IP address, basic HTTP request metadata

**Server never receives:**

- The 256-bit AES-GCM key (generated in the sender's browser/CLI and kept in the URL `#fragment`)
- Plaintext bytes, file names, or passphrases

**Browser protections:**

- The receiver scrubs `#key` from the address bar and session history with `history.replaceState` immediately on load.
- Keys are validated locally **before** the burn endpoint is called; a missing/corrupted key never burns the secret.
- Link-preview crawlers hit the read-only `/meta` endpoint, which never consumes the secret.
- Strict CSP without `unsafe-inline`, `textContent`-only rendering, `no-referrer` policy, `no-store` headers on secret routes and HTML.
- WebCrypto is only available in secure contexts: the UI refuses to encrypt/decrypt over plain HTTP except on `localhost`.

**Cryptography:**

- AES-GCM-256 with a fresh random 256-bit key and fresh random 96-bit IV per secret
- Ciphertext includes the 16-byte GCM authentication tag (tamper detection on decrypt)
- No custom cryptography: browser native `SubtleCrypto` and Node `crypto` only

## Known limitations

- **Ephemeral memory only:** secrets live in a single Node.js process's RAM. Restarting or horizontally scaling requires sticky/single-instance routing; there is no persistence or backup by design.
- **TTL:** unread secrets expire after 24 hours by default; abandoned records are swept every 2 minutes and lazily on meta/burn access.
- **Payload limit:** 512 KB plaintext per secret.
- **No accounts / no audit log:** anyone with the full link can burn the secret once. Share the link over a channel you trust to keep it from being consumed by someone else.
- **Rate limiting is per-process and per-IP:** 30 secret requests per minute by default; shared NATs or proxies can share buckets.
- **Metadata:** the server can observe secret existence, creation time, expiry time, ciphertext size, request timing, and client IP. It cannot observe content.
- **Historical reminder:** the sender's browser/chat/copy-paste history may retain the full link until the secret is burned or expired. This project has not undergone a third-party security audit.
