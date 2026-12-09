# hbsp-server — Hive Blob Storage Protocol

**HBSP** is a content-addressed blob and media storage server built natively for the Hive blockchain. Blobs are addressed by the lowercase hex SHA-256 of their exact bytes, authenticated with Hive posting-authority signatures, and served with immutable caching, strict MIME/sandbox headers, and moderation controls.

## Features

- **Content-addressed SHA-256 storage:** Plain lowercase hex `<sha256>[.<ext>]` paths, canonical extension allowlist (`.png`, `.jpg`/`.jpeg`, `.webp`, `.avif`, `.gif`, `.mp4`, `.webm`, `.mp3`, `.opus`, `.ogg`, `.wav`, `.flac`, `.pdf`, `.txt`, `.json`), byte-range seeking (`206` / `416`), and strong `ETag` + `304 Not Modified` (zero storage egress).
- **Hive posting-key auth:** `Authorization: Hive username=<account> expiry=<unix> sig=<130-hex>` signing `SHA-256(UTF-8("hbsp:v1:<verb>:<sha256>:<expiry>:<account>"))`. Supports multisig `weight_threshold`, ordered Hive RPC failover (`condenser_api.get_accounts`), and single-use signature replay burn.
- **Built-in web UI (`GET /`):** Strict-CSP (`script-src 'self'`, zero inline JS) dark dashboard with live server stats, info, drag-and-drop / clipboard upload, and an authenticated **My Files** browser using `window.hive_keychain` (**Fire Hive Login** or **Hive Keychain**).
- **Abuse & moderation gates:**
  - Minimum Hive display reputation gate (default `REP_MIN=10`, raw `0` = `25`).
  - Two-phase weekly upload quota (`QUOTA_WEEKLY=700`, dedup `200` and `409` uncharged) + per-account burst limiter (`BURST_PER_MIN=60`).
  - Streaming byte cap (`MAX_BYTES=20971520` / 20 MB, aborts `413` on chunked streams) + magic-byte sniffing (`file-type`).
  - Optional account allowlist (`ALLOWED_ACCOUNTS`) for private/single-user servers.
  - Remote JSON blacklists + local override files (`operator-override.json`), enforced at **both** ingest and serve (`451` / `404`), with `SIGHUP` hot reload and optional Cloudflare URL purge.
  - Local-only moderation CLI (`hbsp-admin` — `inspect`, `quarantine`, `takedown`, `ban-account`, `unban`, `audit`) with zero HTTP admin surface.
- **Durable metadata + ephemeral KV:** SQLite WAL (`/data/hbsp.db`) holds blob descriptors, refcounted multi-owner sets, tombstones, quarantine holds, and moderation audit logs. Redis (or in-memory fallback) holds only ephemeral quotas, caches, and replay nonces.
- **Hardened container:** Multi-stage `node:22-bookworm-slim`, non-root `USER node` (`1000:1000`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, bounded `/tmp` tmpfs.

## Quickstart

### Local development (Node >= 22)

```bash
cp config.example.env .env
npm ci
npm run build
npm start
```

Run tests:

```bash
npm test
```

### Docker Compose

```bash
cp config.example.env .env
# Edit .env (set PUBLIC_BASE_URL, S3_* if using S3, ALLOWED_ACCOUNTS if private)
docker compose up -d --build
```

Verify discovery endpoint:

```bash
curl -sS http://127.0.0.1:8088/.well-known/hbsp.json
```

## Endpoints

| Method & Path | Auth | Description |
|---|---|---|
| `GET /` | No | Web UI (`Accept: text/html`) or discovery JSON (`stats`, `info`, `caps`) |
| `GET /.well-known/hbsp.json` | No | Discovery & live aggregate server stats JSON |
| `GET /<sha256>[.<ext>]` | No | Serve blob (`immutable`, CORS `*`, CSP sandbox, `ETag`/`304`, `Range` `206`/`416`) |
| `HEAD /<sha256>[.<ext>]` | No | Metadata-only headers + `ETag` (zero storage egress) |
| `HEAD /upload` | Hive | Upload preflight check (`X-SHA-256`, `X-Content-Length`) — does not burn token |
| `PUT /upload` | Hive | Upload blob (`X-SHA-256` required); `201` created or `200` deduplicated |
| `DELETE /<sha256>` | Hive | Refcounted owner delete; tombstones (`410`) + purges when last owner removed |
| `GET /list/<account>` | Hive | Authenticated own-account blob list (`?limit=&offset=`, token TTL <= 15m) |

All `>=400` responses include `Cache-Control: no-store` and `X-Reason: hbsp:*`.

## Configuration (`.env`)

See [`config.example.env`](config.example.env) for all variables:

- `PORT` (default `8088`), `PUBLIC_BASE_URL`
- `STORE_BACKEND` (`local` or `s3`), `HBSP_DATA_DIR`, `S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_FORCE_PATH_STYLE`
- `REDIS_URL` (optional; defaults to in-memory KV)
- `RPC_URLS` (comma-separated Hive RPC failover nodes)
- `REP_MIN`, `QUOTA_WEEKLY`, `BURST_PER_MIN`, `MAX_BYTES`, `AUTH_TTL_MAX`, `LIST_TTL_MAX`, `LEGAL_SERVE_STATUS` (`451` or `404`)
- `ALLOWED_ACCOUNTS` (optional comma-separated Hive account allowlist; empty = open to all accounts meeting `REP_MIN`)
- `BLACKLIST_URLS`, `BLACKLIST_LOCAL_DIR`, `CF_ZONE_ID`, `CF_TOKEN`

## Operator CLI (`hbsp-admin`)

Run inside the container or repo root (no HTTP admin endpoint exists):

```bash
node dist/src/cli/admin.js inspect <sha256|account>
node dist/src/cli/admin.js quarantine <sha256> --reason "evidence-hold"
node dist/src/cli/admin.js takedown <sha256> --reason "dmca-notice"
node dist/src/cli/admin.js ban-account <account> --purge-blobs --reason "tos-violation"
node dist/src/cli/admin.js unban <sha256|account> --reason "appeal-accepted"
node dist/src/cli/admin.js audit --limit 20
```

Reload blacklists in a running server immediately after local override edits:

```bash
docker kill -s HUP hbsp-server
```

## Security & Privacy

- **Zero telemetry or third-party assets:** No analytics, cookies, or external CDN/script/font requests. The built-in UI runs under strict `Content-Security-Policy: script-src 'self'` and stores only the connected Hive account name in `sessionStorage` for the active tab.
- **Safe network defaults:** Binds to `127.0.0.1` by default on bare-metal runs (`HOST=127.0.0.1`; `Dockerfile` sets `HOST=0.0.0.0` for container bridge routing). Run behind a TLS-terminating reverse proxy (e.g. Caddy/nginx) with IP rate limiting if operating publicly without `ALLOWED_ACCOUNTS`.
- **Vulnerability reporting:** See [`SECURITY.md`](SECURITY.md).

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) — HBSP v1 wire format, Hive auth, moderation, storage, and security specification.

## License

MIT — see [`LICENSE`](LICENSE).
