# Changelog

All notable changes to ZeroTrace-Vault are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-26

First tagged release of the hardened, zero-knowledge ephemeral secret sharing vault.

### Added

- **CI pipeline** (`.github/workflows/ci.yml`) with three jobs: lint + unit/security/coverage, Playwright Chromium E2E, and a read-only non-root Docker runtime smoke test.
- **Playwright E2E suite** (`e2e/vault.spec.js`) covering the real browser flow: encrypt in-browser, share link, crawler-safe meta check, receiver reveal + burn, `#key` scrubbing, replay 404, destroyed view, invalid-key safety, and byte-exact unicode/whitespace round-trip.
- **Automated tooling**: root `package.json` scripts, ESLint flat config, `c8` coverage thresholds on `backend/src`, and Playwright config with automatic local server startup.
- **Expanded unit & adversarial tests** (15 cases) covering sliding-window rate limiter semantics + bounded IP table, TTL eviction, `ALLOWED_ORIGINS` allowlist, trusted-proxy per-IP buckets, HTTPS header mode, and SPA/404 routing. `test_verification.js` is now self-contained with an isolated server.
- **Demo assets**: `assets/demo.gif` (1200×675, real two-tab UI capture storyboard) and `assets/screenshot.png`.
- **Documentation**: overhauled `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/DEPLOYMENT.md`, `.env.example`, and GitHub issue/PR templates.
- Package metadata (`license`, `author`, `repository`, `engines: node >= 20`) for root and backend packages; `.nvmrc` pinned to Node 20.

### Changed

- Backend test script now runs the full security suite; Node.js requirement standardized to 20+ across badges, docs, Docker, and CI.
- `.dockerignore` tightened to keep tests, docs, CI config, and coverage artifacts out of the image build context.

### Removed

- **Dead "Live Demo" Render link and badge** from the README: the previously advertised URL returned HTTP 404 and is not hosted by this project. Self-hosting instructions (Docker Compose, reverse proxy, optional Render blueprint) are documented instead.

### Security

- Retains the hardened baseline: strict CSP without `unsafe-inline`, explicit CORS allowlist, `no-store` on secret routes and HTML, `no-referrer`, frame denial, HSTS/upgrade-insecure-requests under HTTPS mode, atomic burn-on-read under concurrency, bounded vault memory, and `npm audit` clean (0 vulnerabilities).
