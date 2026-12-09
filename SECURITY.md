# Security Policy

## Reporting a Vulnerability

Please report security issues **privately** rather than opening a public GitHub issue:

- Use **GitHub Security Advisories** ("Report a vulnerability") on `mptfire/hbsp-server`.

Include reproduction steps, affected endpoints/files, and impact assessment.

## Scope & Threat Model

- **Authentication:** Hive posting-authority secp256k1 signatures only (`Authorization: Hive ...`). Private keys are never handled or stored by the server.
- **Storage & Serving:** Blobs are content-addressed (`sha256`), MIME-sniffed via magic bytes, and served with `nosniff`, sandboxed `CSP`, and `Content-Disposition: attachment` for non-media types.
- **Abuse Controls:** Reputation gate (`REP_MIN`), weekly & per-minute quotas, streaming byte cap (`MAX_BYTES`), single-use replay guard, optional `ALLOWED_ACCOUNTS` allowlist, and ingest + serve blacklists.
- **Operator Actions:** Moderation (`hbsp-admin`) runs locally only; no HTTP admin surface is exposed.
