# Deployment & Self-Hosting Guide

ZeroTrace-Vault is designed to be self-hosted. **No public hosted instance is operated by this project** — run it on your own machine, VPS, or private platform.

Because secrets live only in process memory, a **single always-on instance** is the supported topology. Do not run multiple replicas behind a load balancer without sticky routing, and do not expect secrets to survive a restart.

## 1. Docker Compose (recommended)

Prerequisite: Docker with the Compose plugin.

```bash
docker compose up --build -d
docker compose ps
curl http://127.0.0.1:3000/api/v1/health
```

Open `http://localhost:3000`. The provided `docker-compose.yml` runs the container with:

- `read_only: true` root filesystem
- `no-new-privileges:true`
- non-root `node` user (from `Dockerfile`)
- built-in healthcheck on `/api/v1/health`

Stop and wipe all in-memory secrets:

```bash
docker compose down
```

## 2. Plain Node.js

Requires **Node.js 20+**.

```bash
npm ci
npm --prefix backend ci
npm start
```

Or run the backend directly:

```bash
cd backend
npm ci --omit=dev
npm start
```

## 3. Configuration

All variables are optional; see `.env.example`.

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP listen port |
| `NODE_ENV` | — | Set to `production` in deployments |
| `TRUST_PROXY` | `false` (`true` when `RENDER=true`) | Trust one upstream proxy hop for `req.ip` and secure headers. Enable only behind a proxy you control; otherwise clients can spoof `X-Forwarded-For` |
| `FORCE_HTTPS` | `false` (`true` when `RENDER=true`) | Emit HSTS and CSP `upgrade-insecure-requests`. Enable only when the public site is HTTPS |
| `ALLOWED_ORIGINS` | empty | Comma-separated CORS allowlist. Empty means same-origin only |
| `RATE_LIMIT_MAX` | `30` | Max `/api/v1/secret/*` requests per client IP per window |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Sliding-window length in milliseconds |
| `MAX_VAULT_SECRETS` | `10000` | Max concurrent unread secrets before `503` |
| `MAX_VAULT_BYTES` | `104857600` (100 MB) | Max total stored ciphertext bytes before `503` |

## 4. HTTPS reverse proxy

Browsers only expose `crypto.subtle` (WebCrypto) in secure contexts. `http://localhost` is treated as secure, but any real domain **must be served over HTTPS** or the UI will refuse to encrypt/decrypt.

### Caddy (automatic TLS)

```caddyfile
vault.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:3000
}
```

Set in the app environment:

```env
TRUST_PROXY=true
FORCE_HTTPS=true
NODE_ENV=production
```

### Nginx + Certbot

```nginx
server {
    listen 443 ssl http2;
    server_name vault.example.com;

    ssl_certificate     /etc/letsencrypt/live/vault.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Also add HSTS at the proxy if you terminate TLS elsewhere, and set `TRUST_PROXY=true` + `FORCE_HTTPS=true`.

> ⚠️ If you expose port 3000 directly without a proxy, keep `TRUST_PROXY=false` and `FORCE_HTTPS=false` so clients cannot spoof `X-Forwarded-For` or receive HSTS on plain HTTP.

## 5. Optional: Render blueprint

`render.yaml` is provided as an optional convenience blueprint for your **own** Render account:

1. Push this repository to your GitHub account.
2. In Render: **New → Blueprint**, select the repository, and apply.
3. Render builds the `Dockerfile` and health-checks `/api/v1/health`.
4. Render sets `RENDER=true`, which automatically enables trusted-proxy handling and HTTPS headers.

Caveats: free instances sleep after idle time (first request is slow, in-memory secrets are lost on spin-down/restart), and you are responsible for your own deployment's availability and security. No project-operated Render URL is maintained.

## 6. Health & monitoring

```bash
curl -fsS https://vault.example.com/api/v1/health
# {"success":true,"data":{"service":"ZeroTrace-Vault","status":"HEALTHY","uptimeSeconds":...},...}
```

- Health endpoint is exempt from rate limiting and never leaks active secret counts.
- Logs never contain ciphertext, IVs, plaintext, or keys.
- Scaling out breaks single-view guarantees unless every request for a given secret ID lands on the same process.

## 7. Production checklist

- [ ] TLS terminates at a proxy you control; `TRUST_PROXY` / `FORCE_HTTPS` match the topology
- [ ] `ALLOWED_ORIGINS` set if a separate frontend origin must call the API
- [ ] Container runs read-only as non-root with `no-new-privileges`
- [ ] Backups/HA not expected: secrets are intentionally ephemeral
- [ ] Verify headers: `content-security-policy` has no `unsafe-inline`, `cache-control: no-store` on `/` and `/api/v1/secret/*`
- [ ] Run `npm run verify` in CI before deploying changes
