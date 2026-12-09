# HBSP — Hive Blob Storage Protocol (v1 Specification)

**HBSP** is a content-addressed blob and media storage protocol built natively for the Hive blockchain. Blobs are addressed by the lowercase hex SHA-256 of their exact bytes, authenticated with Hive posting-authority signatures, and served with immutable caching, strict MIME/sandbox headers, and moderation controls.

---

## 1. Terminology

- **blob:** Arbitrary byte sequence addressed by the 64-character lowercase hex SHA-256 of its exact bytes (`^[0-9a-f]{64}$`).
- **user:** A valid Hive blockchain account name.
- **posting authority:** The set of public keys and `weight_threshold` authorized for an account's `posting` role (`condenser_api.get_accounts`), verified on-chain.
- **descriptor:** JSON metadata object representing a stored blob.

---

## 2. Addressing & Wire Format

### 2.1 `GET /<sha256>[.<ext>]` — Get Blob
- Returns exact blob bytes; `Content-Type` is determined solely from server-side magic-byte inspection (`file-type`, first 8 KB); unknown content defaults to `application/octet-stream`.
- Extensions never influence `Content-Type`. Only extensionless `/<sha256>` or a canonical allowlisted extension matching the sniffed MIME (`.png`, `.jpg`/`.jpeg`, `.webp`, `.avif`, `.gif`, `.mp4`, `.webm`, `.mp3`, `.opus`, `.ogg`, `.wav`, `.flac`, `.pdf`, `.txt`, `.json`) is accepted; unknown or mismatched extensions return `404`.
- Response headers:
  - `Cache-Control: public, max-age=31536000, immutable`
  - `ETag: "<sha256>"` (supports `If-None-Match` → `304 Not Modified` when active and unblocked)
  - `Access-Control-Allow-Origin: *` (on all responses, including errors)
  - `Access-Control-Expose-Headers: X-Reason, Allow`
  - `X-Content-Type-Options: nosniff`
  - `Accept-Ranges: bytes` (`Range: bytes=...` → `206 Partial Content`; unsatisfiable → `416 Range Not Satisfiable`)
  - `Content-Security-Policy: default-src 'none'; media-src 'self'; sandbox`
  - `Cross-Origin-Resource-Policy: cross-origin`
  - `Content-Disposition: inline` for safe media (`image/png`, `image/jpeg`, `image/webp`, `image/avif`, `image/gif`, `audio/*`, `video/mp4`, `video/webm`); `Content-Disposition: attachment` for all other types.

### 2.2 `HEAD /<sha256>[.<ext>]`
- Returns the same headers and `ETag` as `GET` with an empty body and zero storage egress (served from SQLite metadata).

### 2.3 `OPTIONS` & `405`
- Every recognized path responds `204` to `OPTIONS` with `Allow`, `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers: Authorization, Content-Type, X-SHA-256, Range, If-None-Match, X-Content-Length, X-Content-Type`, `Access-Control-Max-Age: 86400`, and `Access-Control-Expose-Headers: Allow, X-Reason`.
- Unsupported HTTP methods on recognized paths return `405 Method Not Allowed` with `Allow`, `X-Reason: hbsp:method-not-allowed`, and `Cache-Control: no-store`.

### 2.4 Pinned Error Status Table

| Status | Trigger | `X-Reason` |
|---|---|---|
| `401` | Missing `Authorization`, bad scheme/grammar, expired/over-TTL token, reused single-use token, bad signature, missing/malformed `X-SHA-256`, `X-SHA-256` inconsistent with signed message | `hbsp:hive-auth-required` / `hbsp:auth-invalid` / `hbsp:auth-expired` / `hbsp:auth-replayed` |
| `403` | Reputation `< REP_MIN`, blacklisted account or hash on upload, non-allowlisted account (`ALLOWED_ACCOUNTS`), non-owner delete, cross-account list, quarantined blob delete | `hbsp:reputation-too-low` / `hbsp:account-blacklisted` / `hbsp:blob-blacklisted` / `hbsp:forbidden` |
| `404` | Unknown blob, disallowed/mismatched extension | `hbsp:blob-not-found` |
| `405` | Unsupported HTTP method on a recognized path | `hbsp:method-not-allowed` |
| `409` | Computed body SHA-256 != `X-SHA-256` binding | `hbsp:hash-mismatch` |
| `410` | Deleted-blob tombstone | `hbsp:blob-deleted` |
| `413` | Body or declared size `> MAX_BYTES` | `hbsp:payload-too-large` |
| `415` | Disallowed media type | `hbsp:unsupported-media-type` |
| `416` | Unsatisfiable byte range | `hbsp:range-not-satisfiable` |
| `429` | Weekly quota or per-minute burst limit exceeded | `hbsp:quota-exceeded` (+ `Retry-After`) |
| `451` | Blacklisted or quarantined blob on serve (configurable to `404`) | `hbsp:blob-unavailable-legal` |
| `503` | Hive RPC, storage, or KV backend failure (fail-closed) | `hbsp:upstream-unavailable` |

All `>=400` responses include `X-Reason` and `Cache-Control: no-store`.

---

## 3. Authentication (Hive Posting Authority)

### 3.1 Authorization Header & Canonical Message
```
Authorization: Hive username=<account> expiry=<unix> sig=<130-char-lowercase-hex>
```
Canonical message (UTF-8, no leading/trailing whitespace):
```
hbsp:v1:<verb>:<sha256-hex>:<expiry-unix>:<account>
```
- `verb` in `upload` | `delete` | `list` | `media`.
- For `list`, `<sha256-hex>` is `-`.
- `digest = SHA-256(UTF-8(canonical_message))`; signed with a Hive posting key via `window.hive_keychain.requestSignBuffer(username, message, "Posting")` (Fire Hive Login or Hive Keychain) or `@hiveio/dhive` `PrivateKey.sign(digest)`.
- `upload` reconstructs the canonical message from the mandatory `X-SHA-256` request header; `delete` reconstructs from the path hash; `list` uses `-`.

### 3.2 Verification Order & Replay Protection
1. Strict grammar validation (`username`, canonical integer `expiry`, 130-char lowercase hex `sig`).
2. Expiry bounds: `now < expiry <= now + 86400` (`list` tokens capped at `now + 900`).
3. Optional `ALLOWED_ACCOUNTS` check (if configured, enforced prior to any outbound RPC).
4. Local secp256k1 public-key recovery (`Signature.fromString(sig).recover(digest)`) prior to any outbound RPC.
5. Account posting authority resolution (`condenser_api.get_accounts`, cached up to 1 h with ordered RPC failover; fail-closed `503` on upstream error) and `weight >= posting.weight_threshold` check.
6. Single-use replay burn for mutating verbs (`upload`, `delete`): `SHA-256(sig)` recorded in Redis (`SET NX EX`) immediately after verification and before reading the request body.

### 3.3 Reputation & Gates
- **Hive display reputation:** `n == 0 ? 25 : (sign(n) * max(log10(|n|) - 9, 0) * 9) + 25` (default `REP_MIN=10`).
- **Two-phase quota:** Read-only sliding-window check (`QUOTA_WEEKLY=700`) and burst check (`BURST_PER_MIN=60`) before body read; weekly window is charged only when a new or reactivated blob is persisted (`201`). Deduplication (`200`) and `409` mismatches are uncharged.
- **Streaming byte cap:** Request bodies stream to a bounded temp file, aborting immediately at `MAX_BYTES + 1` with `413`.

---

## 4. Endpoints

- **`HEAD /upload`:** Authenticated upload preflight (`X-SHA-256`, optional `X-Content-Length`). Does not burn the single-use replay token so an immediate `PUT /upload` with the same signature succeeds.
- **`PUT /upload`:** Stores exact bytes, computes SHA-256, sniffs MIME, and returns a descriptor JSON (`201` created or `200` deduplicated; `user` always reflects the authenticated caller):
  ```json
  {
    "url": "https://cdn.example.com/<sha256>.<ext>",
    "sha256": "<hex>",
    "size": 12345,
    "type": "image/webp",
    "uploaded": 1765287600,
    "user": "alice"
  }
  ```
  (`url` is extensionless for `application/octet-stream`.)
- **`DELETE /<sha256>`:** Refcounted multi-owner delete. Removes caller from owner set (`403` if non-owner, `403` if quarantined, `404` if unknown, `410` if already deleted). When remaining owners reach `0`, tombstones the blob (`deleted`), deletes stored bytes, and triggers CDN cache purge.
- **`GET /list/<account>`:** Authenticated own-account listing (`?limit=&offset=`, `token.username === path.account`, max token TTL 15 min).
- **`GET /`:** Content-negotiated: serves the strict-CSP landing/upload/My Files web UI when `Accept` includes `text/html`, or discovery JSON otherwise.
- **`GET /.well-known/hbsp.json`:** Discovery, capabilities (`upload`, `delete`, `list`), aggregate active stats, and public server limits.

---

## 5. Storage, Moderation & Operations

- **Storage:** Private S3-compatible bucket (AWS SDK v3, stream-through) or local filesystem; never redirects directly to public S3 URLs so serve-side blacklists and sandbox headers always apply.
- **Metadata:** SQLite WAL (`hbsp.db`) stores `blobs`, refcounted `owners`, `deleted`/`quarantined` states, and `audit_log`. Redis stores only ephemeral quotas, caches, and replay nonces.
- **Moderation:** Remote JSON blacklists (`accounts`, `images` in 64-hex or `D{base58}`/`0x12 0x20` formats, `domains`) plus local override files (`operator-override.json`) enforced at both ingest and serve.
- **Operator CLI (`hbsp-admin`):** Local-only CLI (`node dist/src/cli/admin.js`) for `inspect`, `quarantine` (evidence hold), `takedown` (delete + blacklist + purge), `ban-account` (with refcount-safe `--purge-blobs` or `--quarantine-blobs`), `unban`, and `audit`, paired with `SIGHUP` blacklist reload and optional Cloudflare purge-by-URL.
