import { Hono } from 'hono';
import { createHash } from 'node:crypto';
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import type { Deps } from '../index.js';
import { Errors } from '../util/errors.js';
import { parseAuthorization } from '../auth/header.js';
import { requireAuth, requireHash } from '../auth/guard.js';
import { checkReputation } from '../policy/reputation.js';
import { sniff } from '../util/mime.js';
import { buildDescriptor } from '../util/descriptor.js';
import { Quota } from '../policy/quota.js';
import { jsonCorsHeaders, methodNotAllowed, optionsHandler } from './blobHeaders.js';

interface StreamResult {
  tmpPath: string;
  size: number;
  hashHex: string;
  head: Buffer;
}

/**
 * Streams the request body to a temp file with a HARD byte cap (F-09: chunked
 * Transfer-Encoding cannot bypass), hashing incrementally; sniff keeps the
 * first 8 KB. Aborts with 413 at maxBytes + 1.
 */
async function streamBody(req: Request, cap: number, tmpPath: string): Promise<StreamResult> {
  const hash = createHash('sha256');
  let size = 0;
  const head: Buffer[] = [];
  let headLen = 0;
  const ws = await import('node:fs').then((fs) => fs.createWriteStream(tmpPath));
  try {
    if (!req.body) {
      // empty body: hash of empty bytes; will mismatch any claim → 409 below
      hash.update(Buffer.alloc(0));
    } else {
      const reader = req.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > cap) {
          await reader.cancel();
          throw Errors.tooLarge();
        }
        if (headLen < 8192) {
          const take = value.subarray(0, Math.min(value.length, 8192 - headLen));
          head.push(Buffer.from(take));
          headLen += take.length;
        }
        hash.update(value);
        await new Promise<void>((resolve, reject) => {
          ws.write(value, (e: Error | null | undefined) => (e ? reject(e) : resolve()));
        });
      }
    }
    await new Promise<void>((resolve, reject) => {
      ws.end((e: Error | null | undefined) => (e ? reject(e) : resolve()));
    });
  } catch (e) {
    try {
      ws.close();
      await rm(tmpPath, { force: true });
    } catch {
      /* ignore */
    }
    throw e;
  }
  return { tmpPath, size, hashHex: hash.digest('hex'), head: Buffer.concat(head) };
}

export function uploadRoute(deps: Deps): Hono {
  const r = new Hono();
  const { db, store, config, kv } = deps;
  const quota = new Quota(kv, config.quotaWeekly, config.burstPerMin);

  async function authorizeUpload(c: any, now: number, replayGuard: boolean) {
    // Check Authorization presence/scheme BEFORE X-SHA-256 so unauthenticated
    // requests fail with 401 hbsp:hive-auth-required.
    const authHeader = c.req.header('authorization');
    parseAuthorization(authHeader);

    // The Authorization header carries no hash field — the binding arrives in
    // X-SHA-256 and the canonical message is reconstructed from it.
    const hashClaim = requireHash(c.req.header('x-sha-256'), 'X-SHA-256 binding');

    const auth = await requireAuth({
      header: authHeader,
      verb: 'upload',
      hash: hashClaim,
      now,
      authTtlMax: config.authTtlMax,
      listTtlMax: config.listTtlMax,
      resolver: deps.resolver,
      kv,
      replayGuard,
      allowedAccounts: config.allowedAccounts,
    });
    checkReputation(auth.acct.reputation, config.repMin);
    deps.blacklist.checkAccount(auth.username);
    deps.blacklist.checkHash(hashClaim);
    return { username: auth.username, hashClaim };
  }

  r.on('OPTIONS', '/upload', optionsHandler('PUT, HEAD, OPTIONS'));

  // E-03: HEAD /upload preflight. Hono routes HEAD through GET handlers, so GET is rejected with 405.
  r.get('/upload', async (c) => {
    if (c.req.method !== 'HEAD') {
      return methodNotAllowed('PUT, HEAD, OPTIONS')(c);
    }
    const now = Math.floor(Date.now() / 1000);
    const { username, hashClaim } = await authorizeUpload(c, now, false);
    const existing = db.getBlob(hashClaim);
    if (existing && existing.status === 'quarantined') {
      throw Errors.blobBlacklisted();
    }
    const xcl = c.req.header('x-content-length');
    if (xcl !== undefined) {
      const trimmed = xcl.trim();
      if (!/^(?:0|[1-9][0-9]*)$/.test(trimmed)) {
        throw Errors.authInvalid('invalid X-Content-Length');
      }
      if (Number(trimmed) > config.maxBytes) {
        throw Errors.tooLarge();
      }
    }
    await quota.precheck(username, now);
    return c.body(null, 200, { ...jsonCorsHeaders, 'cache-control': 'no-store' });
  });

  r.put('/upload', async (c) => {
    const now = Math.floor(Date.now() / 1000);
    const { username, hashClaim } = await authorizeUpload(c, now, true);
    const auth = { username };
    await quota.precheck(auth.username, now);

    // Early Content-Length pre-check before opening a temp file (spec §8)
    const clHeader = c.req.header('content-length');
    if (clHeader !== undefined) {
      const cl = Number(clHeader);
      if (Number.isFinite(cl) && cl > config.maxBytes) throw Errors.tooLarge();
    }

    // stream to temp with hard byte cap; incremental sha256; first-8KB sniff
    const tmpDir = await store.tmpDir();
    const tmpPath = join(tmpDir, `up-${randomUUID()}`);
    const streamed = await streamBody(c.req.raw, config.maxBytes, tmpPath);

    try {
      if (streamed.hashHex !== hashClaim) throw Errors.hashMismatch();

      const sniffed = await sniff(streamed.head);
      const existing = db.getBlob(hashClaim);

      if (existing && existing.status === 'quarantined') {
        throw Errors.blobBlacklisted();
      }

      if (existing && existing.status === 'active') {
        // dedup → 200, NOT quota-charged, never leaks a prior uploader
        db.addOwner(hashClaim, auth.username, now);
        if ((await store.sizeOf(hashClaim)) === null) {
          await store.commit(tmpPath, hashClaim); // defensive repair, uncharged
        } else {
          await rm(tmpPath, { force: true });
        }
        return c.json(
          buildDescriptor(config.publicBaseUrl, {
            sha256: hashClaim,
            size: existing.size,
            mime: existing.mime,
            ext: existing.ext,
            uploaded: existing.created_at,
            user: auth.username,
          }),
          200,
          jsonCorsHeaders,
        );
      }

      // new blob OR reactivation of a deleted (non-blacklisted) blob
      // commit storage first, then record atomically in SQLite transaction so
      // concurrent first-uploads resolve cleanly without PRIMARYKEY crashes.
      await store.commit(tmpPath, hashClaim);
      const rec = db.recordUpload({
        sha256: hashClaim,
        size: streamed.size,
        mime: sniffed.mime,
        ext: sniffed.ext,
        account: auth.username,
        now,
      });

      if (rec.outcome === 'quarantined') {
        throw Errors.blobBlacklisted();
      }

      if (rec.outcome === 'dedup') {
        return c.json(
          buildDescriptor(config.publicBaseUrl, {
            sha256: hashClaim,
            size: rec.row.size,
            mime: rec.row.mime,
            ext: rec.row.ext,
            uploaded: rec.row.created_at,
            user: auth.username,
          }),
          200,
          jsonCorsHeaders,
        );
      }

      await quota.commit(auth.username, now);
      return c.json(
        buildDescriptor(config.publicBaseUrl, {
          sha256: hashClaim,
          size: streamed.size,
          mime: sniffed.mime,
          ext: sniffed.ext,
          uploaded: now,
          user: auth.username,
        }),
        201,
        jsonCorsHeaders,
      );
    } catch (e) {
      await rm(tmpPath, { force: true });
      throw e;
    }
  });

  r.all('/upload', methodNotAllowed('PUT, HEAD, OPTIONS'));

  return r;
}
