# Contributing to ZeroTrace-Vault

Thanks for helping improve ZeroTrace-Vault! Contributions of all sizes are welcome: bug fixes, tests, documentation, and security hardening.

## Ground rules

- **Never** weaken the zero-knowledge or burn-on-read guarantees.
- **Do not** open public issues for security vulnerabilities — follow [SECURITY.md](SECURITY.md).
- Keep the runtime dependency footprint small (currently only `express`, `cors`, `helmet`).
- Preserve whitespace in secrets (never `.trim()` plaintext or keys inside the flow).
- Keep the UI free of `unsafe-inline` scripts/styles and render user data with `textContent`.

## Local development

Prerequisites: **Node.js 20+** (see `.nvmrc`) and npm.

```bash
# install root tooling (lint, coverage, Playwright) + backend dependencies
npm ci
npm --prefix backend ci

# start the app at http://localhost:3000
npm start
```

Browser encryption requires a secure context: `http://localhost` and `http://127.0.0.1` work in modern browsers; use HTTPS for any other host.

## Project layout

| Path | Purpose |
| --- | --- |
| `backend/src/server.js` | Express app factory, security headers, CORS, error handling |
| `backend/src/routes.js` | REST API for create / meta / burn / health |
| `backend/src/vaultStore.js` | Bounded ephemeral in-memory vault |
| `backend/src/rateLimiter.js` | Sliding-window IP rate limiter |
| `frontend/public/` | Zero-dependency browser UI + WebCrypto engine |
| `cli/zerotrace-cli.js` | Terminal client (HTTP/HTTPS + stdin pipes) |
| `tests/` | Security, concurrency, lifecycle, and unit tests |
| `e2e/` | Playwright real-browser tests |
| `assets/` | Architecture SVG, screenshot, and demo GIF |

## Checks before opening a PR

```bash
npm run lint            # ESLint flat config
npm run test:coverage   # 15 security/lifecycle tests + thresholds
npm run test:e2e        # Playwright Chromium (npx playwright install chromium first)
npm run test:verify     # self-contained quick lifecycle check
```

Or run everything at once:

```bash
npm run verify
```

If Playwright browsers are not installed yet:

```bash
npx playwright install chromium
```

CI (`.github/workflows/ci.yml`) runs lint + unit/coverage, Playwright E2E, and a read-only non-root Docker smoke test on every push and pull request.

## Adding tests

- Backend fixes should come with a test in `tests/comprehensive_test.js` (or a new file under `tests/` wired into `tests/run-unit.js`).
- UI flow changes should update or extend `e2e/vault.spec.js`.
- Keep tests deterministic and self-contained: start servers on an ephemeral port (`0`) and close them in `finally`.

## Demo assets

`assets/demo.gif` and `assets/screenshot.png` are captured from a real local two-tab session with Playwright and assembled into a captioned storyboard. If you change the UI, regenerate them so the README shows the current design. Keep the GIF at **1200×675** and roughly **15–20 seconds**.

## Commit style

Use short conventional commits, for example:

- `fix(backend): reject oversized IV before decoding`
- `test(crypto): cover concurrent burn race`
- `docs(readme): clarify self-hosting steps`

## Pull request checklist

- [ ] `npm run lint` passes
- [ ] `npm run test:coverage` passes
- [ ] `npm run test:e2e` passes (or CI confirms)
- [ ] Security impact considered (zero-knowledge, burn-on-read, headers, rate limits)
- [ ] Documentation updated if behavior or configuration changed

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
