<div align="center">

# 🛡️ ZeroTrace-Vault — Zero-Knowledge Ephemeral Secret Sharing Vault

[![CI](https://github.com/Atulkumar5772/ZeroTrace-Vault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Atulkumar5772/ZeroTrace-Vault/actions/workflows/ci.yml)
[![Security: Zero-Knowledge](https://img.shields.io/badge/Security-Zero--Knowledge-10b981?style=for-the-badge&logo=shield)](https://github.com/Atulkumar5772/ZeroTrace-Vault/blob/main/SECURITY.md)
[![Encryption: AES-GCM-256](https://img.shields.io/badge/Encryption-AES--GCM--256-0284c7?style=for-the-badge&logo=lock)](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/encrypt)
[![RFC 3986 Anchor](https://img.shields.io/badge/RFC_3986-Key_Isolation-8b5cf6?style=for-the-badge)](https://datatracker.ietf.org/doc/html/rfc3986)
[![Release](https://img.shields.io/github/v/release/Atulkumar5772/ZeroTrace-Vault?style=for-the-badge&color=10b981&logo=github)](https://github.com/Atulkumar5772/ZeroTrace-Vault/releases/latest)
[![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/Atulkumar5772/ZeroTrace-Vault?style=for-the-badge&logo=github&color=fe428e)](https://github.com/Atulkumar5772/ZeroTrace-Vault/stargazers)

<img src="assets/demo.gif" alt="ZeroTrace-Vault demo — encrypt a secret in the browser, share a one-time link with the key in the #fragment, receiver reveals and burns it, second visit shows 404 destroyed" width="100%"/>

*Browser-native WebCrypto **AES-GCM-256** encryption, **RFC 3986** URL-fragment key isolation, and an atomic **burn-on-read** ephemeral engine. **Self-hosted** — no public hosted demo is operated for this project.*

**Run it in 30 seconds:** `docker compose up --build` → open **http://localhost:3000**

<br>

> ⭐ **Support Open Source Privacy:** If you find this project valuable, please consider giving it a **Star ⭐ on GitHub!** It takes 1 second and motivates future cryptographic and privacy tooling.

</div>

---

## 📖 Table of Contents

1. [Why ZeroTrace-Vault Exists](#-1-why-zerotrace-vault-exists)
2. [The Zero-Knowledge Guarantee](#-2-the-zero-knowledge-guarantee-rfc-3986-anchor-isolation)
3. [Strict Single-View Policy (Burn-on-Read)](#-3-strict-single-view-policy-burn-on-read)
4. [Features & UI Preview](#-4-features--ui-preview)
5. [Architecture & Project Structure](#-5-architecture--project-structure)
6. [Quick Start](#-6-quick-start)
7. [CLI Usage](#-7-cli-usage)
8. [API Reference](#-8-api-reference)
9. [Configuration](#-9-configuration)
10. [Testing & CI](#-10-testing--ci)
11. [Security, Limitations & Reporting](#-11-security-limitations--reporting)
12. [Self-Hosting](#-12-self-hosting)
13. [License & Author](#-license--author)

---

## 💡 1. Why ZeroTrace-Vault Exists

In the **Uber 2022 Breach**, an attacker compromised corporate AWS and VPN infrastructure after a DevOps engineer shared admin credentials in an internal **Slack channel**. A single search for `AWS_SECRET_ACCESS_KEY` was enough for root access.

Corporate chats (Slack, WhatsApp, Teams, Email) are **permanent, indexed, searchable databases**. Credentials shared there remain vulnerable indefinitely.

Most pastebins encrypt on the server or hold plaintext in memory — a compromised server or rogue admin exposes every secret. ZeroTrace-Vault instead encrypts **only in the browser or CLI**, so the server is mathematically unable to read what it stores.

---

## 🔐 2. The Zero-Knowledge Guarantee (RFC 3986 Anchor Isolation)

`ZeroTrace-Vault` guarantees that **even the server owner or cloud hosting provider cannot read the shared secrets.**

### How `#` Anchor Isolation Works

1. Alice's browser (or CLI) generates a **256-bit AES-GCM** key locally.
2. The secret is encrypted on Alice's machine with a fresh **96-bit random IV** and a **16-byte auth tag**.
3. Alice sends **only ciphertext + IV** to the server. The key is never transmitted.
4. Alice shares a URL in the form `http(s)://host/v/<uuid>#<key>`.
5. Per **RFC 3986**, browsers **never transmit the `#fragment`** in HTTP requests. The key stays strictly in the receiver's browser memory.
6. On load, the receiver's browser validates the key locally and immediately scrubs `#key` from the address bar and session history with `history.replaceState`. A missing or corrupted key shows a warning and **does not burn** the secret.

What the server can see: ciphertext, IV, ciphertext size, timestamps, secret ID, client IP. It **never** sees plaintext or the key.

### Cryptographic Lifecycle

```text
[ Alice Browser / CLI ] ──(AES-GCM-256 ciphertext + IV)──▶ [ ZeroTrace Server ] ──▶ [ Ephemeral RAM only ]
          │                                                                                   │
          └──▶ Share: https://vault.example/v/{UUID}#{Key}                                    │
                     (key never leaves the browser; #fragment never sent over HTTP)          │
                                                                                            ▼
[ Bob Browser ] ◀── POST /api/v1/secret/{UUID}/burn (atomic fetch + purge) ─────────────────┘
   validates key locally → decrypts with #Key → shows plaintext → second read = 404
```

The existing architecture diagram lives at [`assets/zerotrace-preview.svg`](assets/zerotrace-preview.svg).

---

## 🔥 3. Strict Single-View Policy (Burn-on-Read)

1. **Pre-flight crawl protection (`GET /api/v1/secret/:id/meta`)**
   Slack, WhatsApp, Discord, and other link-preview crawlers can only read metadata. The secret is **not** consumed.
2. **Atomic burn execution (`POST /api/v1/secret/:id/burn`)**
   When the receiver confirms **Reveal & Burn**, the server deletes the record from its `Map` and returns the ciphertext in one synchronous step. Under 20 concurrent burn requests, **exactly one succeeds** and the other 19 receive `404`.
3. **Second-attempt defense**
   Any later request with the same UUID returns `404 ALREADY_BURNED`; the browser shows **“404: Secret Destroyed”**.
4. **Client-side key gate**
   Missing/truncated `#key` or unavailable WebCrypto is detected **before** the burn endpoint is called, so a bad link cannot destroy the real receiver's secret.
5. **TTL eviction**
   Unread secrets expire after **24 hours** by default and are swept every 2 minutes (and lazily on access). Expired records are released from memory.

---

## ✨ 4. Features & UI Preview

<img src="assets/screenshot.png" alt="ZeroTrace-Vault create view — secret payload encrypted in-browser" width="100%"/>

### Security engineering

- **Client-side WebCrypto AES-GCM-256** — zero external crypto libraries in the browser; fresh 256-bit key and 96-bit IV per secret
- **RFC 3986 `#fragment` key isolation** — key never hits the wire; fragment scrubbed from URL/history on load
- **Crawler-safe metadata endpoint** — preview bots cannot burn secrets
- **Strict CSP without `unsafe-inline`**, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store` on secret routes and HTML, HSTS + `upgrade-insecure-requests` in HTTPS mode
- **Explicit CORS same-origin/allowlist** — never reflects arbitrary origins
- **Sliding-window rate limiter** (30 secret requests/min/IP by default, bounded IP table, `RateLimit-*` + `Retry-After` headers); health check exempt
- **Bounded memory vault** — max active secrets (10,000) and max total bytes (100 MB) with `503` backpressure to prevent OOM DoS
- **Strict structural validation** — UUID v4 IDs, Base64URL ciphertext/IV, exact 12-byte IV, 16-byte tag minimum, 512 KB plaintext limit
- **XSS-safe rendering** — decrypted and generated values are always written with `textContent`
- **Whitespace-preserving** — secrets are encrypted/decrypted byte-exact, including leading/trailing spaces, newlines, and unicode

### Developer experience

- **Zero frontend build step** — plain HTML/CSS/JS, no frameworks, no CDNs
- **CLI with UNIX pipes** — `cat ~/.ssh/id_rsa | node cli/zerotrace-cli.js`
- **Docker hardened by default** — multi-stage build, non-root `node` user, `read_only: true`, `no-new-privileges`, built-in healthcheck
- **CI that proves it works** — ESLint, 15 security/lifecycle tests with c8 thresholds, self-contained lifecycle verification, 3 Playwright Chromium E2E tests, and a read-only non-root Docker runtime smoke test
- **Self-contained tests** — start an isolated server on an ephemeral port; no external services required

---

## 🏗️ 5. Architecture & Project Structure

| Layer | Technology | Role |
| --- | --- | --- |
| **Cryptography** | Browser WebCrypto `SubtleCrypto` / Node `crypto` | AES-GCM-256, 96-bit IV, 256-bit key, 16-byte auth tag |
| **Backend** | Node.js 20+, Express 4 | REST API, bounded in-memory vault, sliding-window rate limiter, Helmet security headers |
| **Frontend** | Vanilla HTML5 / CSS3 / JS | Dark glassmorphic console UI, live TTL countdown, clipboard support |
| **CLI** | Node.js (`cli/zerotrace-cli.js`) | Encrypt + upload from terminal or stdin; prints share URL |
| **Container** | Docker multi-stage, Docker Compose | Non-root, read-only runtime with healthcheck |
| **Quality** | ESLint 10, c8, Playwright, GitHub Actions | Lint, coverage thresholds, real-browser E2E, Docker smoke test |

```text
ZeroTrace-Vault/
├── .github/
│   ├── workflows/ci.yml              # lint+coverage · Playwright E2E · Docker smoke
│   ├── ISSUE_TEMPLATE/               # bug report, feature request, contact links
│   └── PULL_REQUEST_TEMPLATE.md
├── assets/
│   ├── demo.gif                      # real local flow, 1200×675, ~18 s
│   ├── screenshot.png                # create view (real capture)
│   └── zerotrace-preview.svg         # architecture overview
├── backend/
│   ├── package.json                  # express, cors, helmet
│   └── src/
│       ├── server.js                 # app factory, CSP/CORS/HSTS, error handling
│       ├── routes.js                 # create / meta / burn / health
│       ├── vaultStore.js             # bounded ephemeral RAM store + TTL sweeper
│       └── rateLimiter.js            # sliding-window IP limiter
├── cli/zerotrace-cli.js              # terminal client (HTTP/HTTPS + stdin)
├── frontend/public/
│   ├── index.html                    # create · share · confirm · revealed · burned · invalid key
│   ├── style.css                     # dark glassmorphic styling
│   ├── crypto.js                     # browser WebCrypto AES-GCM-256 engine
│   └── app.js                        # routing, burn flow, clipboard, hashchange handling
├── e2e/vault.spec.js                 # Playwright real-browser tests (3)
├── tests/
│   ├── comprehensive_test.js         # 15 security, concurrency, validation, unit tests
│   └── run-unit.js                   # comprehensive + lifecycle verification runner
├── test_verification.js              # self-contained end-to-end lifecycle check
├── docs/DEPLOYMENT.md                # Docker, HTTPS reverse proxy, Render blueprint, env vars
├── .env.example                      # documented runtime configuration
├── eslint.config.js                  # flat ESLint config (Node + browser)
├── playwright.config.js              # auto-starts server for E2E
├── docker-compose.yml                # hardened one-command local deploy
├── Dockerfile                        # multi-stage, non-root, healthcheck
├── render.yaml                       # optional self-owned Render blueprint
├── SECURITY.md · CONTRIBUTING.md · CHANGELOG.md
└── LICENSE                           # MIT
```

---

## 🚀 6. Quick Start

### Option A — Docker Compose (recommended)

```bash
docker compose up --build -d
curl http://127.0.0.1:3000/api/v1/health
```

Open **http://localhost:3000**. The compose file runs the container read-only, non-root, with `no-new-privileges` and a healthcheck. Stop with `docker compose down` (all in-memory secrets are wiped).

### Option B — Plain Node.js (20+)

```bash
npm ci
npm --prefix backend ci
npm start
```

Or only the app runtime:

```bash
cd backend
npm ci --omit=dev
npm start
```

> **WebCrypto requires a secure context.** `http://localhost` and `http://127.0.0.1` work in modern browsers. Any other host **must be HTTPS** — the UI refuses to encrypt or decrypt over plain HTTP. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for TLS reverse-proxy setups.

### Try the flow

1. Open `http://localhost:3000` and paste a secret → **Encrypt & Generate One-Time Link**.
2. Copy the link; note the key sits after `#` and never leaves your browser.
3. Open the link in another browser profile/window → **Click to Reveal & Burn Secret**.
4. The plaintext appears, the server copy is already gone, and reopening the link shows **404: Secret Destroyed**.

---

## 💻 7. CLI Usage

Encrypts locally with `crypto` (AES-256-GCM) and uploads only ciphertext + IV:

```bash
# Direct string against default http://localhost:3000
node cli/zerotrace-cli.js "my-production-token"

# Stdin pipe (any file/command output)
cat ~/.ssh/id_rsa | node cli/zerotrace-cli.js

# Secret starting with a dash
node cli/zerotrace-cli.js -- "-starts-with-dash"

# Target your self-hosted HTTPS deployment
ZEROTRACE_URL=https://vault.example.com node cli/zerotrace-cli.js "my-production-token"

# Help
node cli/zerotrace-cli.js --help
```

Environment variables: `ZEROTRACE_URL` (full base URL) or `ZEROTRACE_PROTOCOL`, `ZEROTRACE_HOST`, `ZEROTRACE_PORT`. The CLI prints the one-time share URL containing the `#key` fragment. Max plaintext: **512 KB**.

---

## 🔌 8. API Reference

Base path: `/api/v1`. All `/api/v1/secret/*` responses send `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, `Expires: 0`. Rate limit (default 30 requests/min/IP) applies to all secret endpoints; `/health` is exempt.

| Method | Path | Body | Success | Common errors |
| --- | --- | --- | --- | --- |
| `GET` | `/health` | — | `200` `{ service, status: "HEALTHY", uptimeSeconds }` | — |
| `POST` | `/secret/create` | `{ ciphertext, iv }` | `201` `{ id }` | `400 INVALID_BODY / MISSING_PAYLOAD`, `400 INVALID_JSON`, `413 PAYLOAD_TOO_LARGE`, `422 INVALID_FORMAT`, `429 RATE_LIMIT_EXCEEDED`, `503 VAULT_CAPACITY_REACHED` |
| `GET` | `/secret/:id/meta` | — | `200` `{ exists: true, createdAt, expiresAt }` | `400 INVALID_ID`, `404 NOT_FOUND_OR_BURNED`, `429` |
| `POST` | `/secret/:id/burn` | — | `200` `{ ciphertext, iv }` — record deleted atomically | `400 INVALID_ID`, `404 ALREADY_BURNED`, `429` |

- `id` must be a UUID v4; `iv` must decode to exactly **12 bytes**; `ciphertext` must be Base64URL decoding to **16 bytes (tag) to 512 KB + 16 bytes**.
- Unknown `/api/*` routes return JSON `404 ENDPOINT_NOT_FOUND`; `/favicon.ico` returns `204`; `GET /` and `GET /v/*` serve the SPA with `no-store`.
- Body limit: `750kb` JSON (accommodates Base64URL expansion of a 512 KB secret). Malformed JSON → `400 INVALID_JSON`; oversized body → `413 PAYLOAD_TOO_LARGE`.

---

## ⚙️ 9. Configuration

All variables are optional; defaults shown. Copy [`.env.example`](.env.example) for a documented template.

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP listen port |
| `NODE_ENV` | — | Set `production` in deployments |
| `TRUST_PROXY` | `false` (`true` if `RENDER=true`) | Trust one reverse-proxy hop for `req.ip` and secure headers. Only enable behind a proxy you control |
| `FORCE_HTTPS` | `false` (`true` if `RENDER=true`) | Emit HSTS and CSP `upgrade-insecure-requests`. Only enable when publicly served over HTTPS |
| `ALLOWED_ORIGINS` | empty | Comma-separated extra CORS origins. Empty means same-origin only |
| `RATE_LIMIT_MAX` | `30` | Secret requests allowed per client IP per window |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Sliding-window size in ms |
| `MAX_VAULT_SECRETS` | `10000` | Max concurrent unread secrets before `503` |
| `MAX_VAULT_BYTES` | `104857600` (100 MB) | Max total stored ciphertext bytes before `503` |

> ⚠️ Never set `TRUST_PROXY=true` on a directly exposed server — clients could spoof `X-Forwarded-For` and bypass per-IP rate limits.

---

## 🧪 10. Testing & CI

### Run locally

```bash
npm ci
npm --prefix backend ci

npm run lint            # ESLint 10 flat config (backend, frontend, cli, tests, e2e)
npm run test:unit       # 15 security/lifecycle/unit tests + self-contained lifecycle verification
npm run test:coverage   # same + c8 thresholds on backend/src
npm run test:e2e        # 3 Playwright Chromium tests (npx playwright install chromium first)
npm run test:verify     # quick self-contained lifecycle check
npm run verify          # lint + coverage + E2E
```

### What is covered

| Suite | Count | Highlights |
| --- | --- | --- |
| `tests/comprehensive_test.js` | 15 tests | health privacy, Base64URL/IV/tag validation, malformed JSON / oversized body status codes, AES-GCM lifecycle + `no-store`, 20-way concurrent burn race (exactly 1 × 200, 19 × 404), UUID/route errors, strict CORS + CSP without `unsafe-inline`, bounded vault memory, `X-Forwarded-For` spoof resistance + `/health` exemption, CLI `--help` + upload, sliding-window limiter + bounded IP table, TTL eviction & payload edge cases, `ALLOWED_ORIGINS` allowlist, `trustProxy` + `forceHttps` modes, SPA fallback vs unknown-path 404 |
| `test_verification.js` | lifecycle check | self-contained isolated server: encrypt → create → meta (not burned) → burn → decrypt match → second burn `404` |
| `e2e/vault.spec.js` | 3 browser tests | sender encrypt → share → crawler meta safe → receiver reveal + burn → exact plaintext → `#key` scrubbed from URL → replay `404` → burned view; missing/truncated key never burns and corrected hash link works; unicode/multiline/leading-trailing whitespace byte-exact round-trip with no HTML injection |
| CI `docker-smoke` | runtime check | builds `Dockerfile`, runs read-only non-root container, asserts health, CSP without `unsafe-inline`, `X-Powered-By` absent, create → burn → replay `404` |

Coverage thresholds on `backend/src`: **lines ≥ 85%, statements ≥ 85%, functions ≥ 90%, branches ≥ 75%** (enforced by `npm run test:coverage`).

### CI workflows (`.github/workflows/ci.yml`)

| Job | What it does |
| --- | --- |
| `Lint · unit & crypto tests · coverage` | Node 20 · `npm ci` · `npm run lint` · `npm run test:coverage` |
| `Playwright E2E · real browser burn lifecycle` | Node 20 · installs Chromium · `npm run test:e2e` · uploads report on failure |
| `Docker build · hardened runtime smoke test` | Builds image, runs read-only + `no-new-privileges` + non-root, HTTP + burn assertions |

CI runs on every push to `main`, every pull request, and manual `workflow_dispatch`.

---

## 🛡️ 11. Security, Limitations & Reporting

- **Security policy & threat model:** [SECURITY.md](SECURITY.md)
- **Report a vulnerability privately:** email **atulchoudhary181005@gmail.com** (do not open a public issue)
- **Automated dependency audit:** `npm audit --omit=dev` → 0 vulnerabilities at release time

### Honest limitations

- **Single-process, in-memory only:** secrets do not survive restarts and cannot be shared across multiple replicas without sticky routing. There is no database, backup, or persistence layer by design.
- **No public hosted demo:** the project does not operate a live URL; run it yourself locally or self-host.
- **No accounts:** whoever holds the complete link (including `#key`) can consume the secret once. Share links over a channel you trust.
- **Metadata is visible to the server:** existence, timestamps, ciphertext length, IP, and request timing — but never plaintext or keys.
- **Link history:** chat apps, clipboards, or browser history on the sender/receiver side may retain the full link until the secret is burned or expires.
- **Not third-party audited:** cryptography uses standard browser WebCrypto and Node `crypto`, but this codebase has not undergone an external security audit.
- **HTTPS required off localhost:** WebCrypto is unavailable in insecure contexts; the UI blocks encryption/decryption instead of degrading silently.

---

## 🌐 12. Self-Hosting

No hosted demo is provided. Deployment options — Docker Compose, plain Node.js, HTTPS reverse proxy with Caddy/Nginx, environment tuning, optional self-owned Render blueprint, and a production checklist — are documented in **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

```bash
# One-command local / VPS deploy
docker compose up --build -d
```

For production: terminate TLS at a reverse proxy you control and set `TRUST_PROXY=true`, `FORCE_HTTPS=true`, `NODE_ENV=production`.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

Demo assets were captured from a real local two-tab session using Playwright headless Chromium; credentials visible in the demo are the public AWS documentation example values, not real secrets.

---

## 👨‍💻 Author

<div align="center">

### Atul Kumar
**Computer Science Student @ PIET Jaipur (2024–2028) • Red Hat Intern • Salesforce Developer**

<p align="center">
  <a href="https://github.com/Atulkumar5772" target="_blank">
    <img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white"/>
  </a>
  &nbsp;
  <a href="https://www.linkedin.com/in/atul-kumar-454b34380/" target="_blank">
    <img src="https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white"/>
  </a>
</p>

</div>
