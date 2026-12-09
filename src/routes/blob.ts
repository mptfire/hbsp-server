import { Hono } from 'hono';
import type { Deps } from '../index.js';
import { Errors } from '../util/errors.js';
import { requireAuth } from '../auth/guard.js';
import { contentDispositionFor } from '../util/mime.js';
import { blobHeaders, etagMatches, jsonCorsHeaders, methodNotAllowed, optionsHandler, parseRange } from './blobHeaders.js';

const BLOB_PATH_RE = /^([0-9a-f]{64})(?:\.([a-z0-9]+))?$/;

export function splitHashExt(hb: string): { hash: string; ext: string | null } | null {
  const m = BLOB_PATH_RE.exec(hb);
  if (!m) return null;
  return { hash: m[1], ext: m[2] ?? null };
}

function extMatches(reqExt: string | null, canonicalExt: string | null): boolean {
  if (!reqExt) return true;
  if (!canonicalExt) return false;
  return reqExt === canonicalExt || (canonicalExt === 'jpg' && reqExt === 'jpeg');
}

export function purgeUrls(base: string, hash: string, ext: string | null): string[] {
  const urls = [`${base}/${hash}`];
  if (ext) urls.push(`${base}/${hash}.${ext}`);
  if (ext === 'jpg') urls.push(`${base}/${hash}.jpeg`);
  return urls;
}

export function blobRoutes(deps: Deps): Hono {
  const r = new Hono();
  const { db, store, blacklist, config, kv, resolver, purge } = deps;

  r.on('OPTIONS', '/:hb', optionsHandler('GET, HEAD, DELETE, OPTIONS'));

  const serve = async (c: any, headOnly: boolean) => {
    const hb = c.req.param('hb') ?? '';
    const parsed = splitHashExt(hb);
    if (!parsed) throw Errors.notFound('unrecognised path');
    const { hash, ext } = parsed;

    const b = db.getBlob(hash);
    if (!b) throw Errors.notFound();
    if (b.status === 'deleted') throw Errors.blobDeleted();
    if (b.status === 'quarantined') {
      if (config.legalServeStatus === 404) throw Errors.notFound();
      throw Errors.legal();
    }
    if (blacklist.isHashBlocked(hash)) {
      if (config.legalServeStatus === 404) throw Errors.notFound();
      throw Errors.legal();
    }
    if (!extMatches(ext, b.ext)) {
      throw Errors.notFound('extension mismatch');
    }

    const etag = `"${hash}"`;
    const headers = blobHeaders(b.mime, { 'content-disposition': contentDispositionFor(b.mime), etag });

    if (etagMatches(c.req.header('if-none-match'), hash)) {
      // E-05: 304 after status/blacklist/ext checks — zero storage egress, never 304 for blocked/deleted blobs
      return c.body(null, 304, {
        etag,
        'cache-control': headers['cache-control'],
        'access-control-allow-origin': '*',
        'access-control-expose-headers': 'X-Reason, Allow',
      });
    }

    if (headOnly) {
      // HEAD answered from SQLite metadata — zero storage egress (REV 2.1)
      headers['content-length'] = String(b.size);
      return c.body(null, 200, headers);
    }

    const range = parseRange(c.req.header('range'), b.size);
    if (range === 'unsat') {
      return c.body(null, 416, {
        ...headers,
        'content-range': `bytes */${b.size}`,
        'cache-control': 'no-store',
        'x-reason': 'hbsp:range-not-satisfiable',
      });
    }
    const stream = await store.get(hash, range ?? undefined);
    if (!stream) throw Errors.notFound();
    if (range) {
      headers['content-range'] = `bytes ${range.start}-${range.end}/${b.size}`;
      headers['content-length'] = String(range.end - range.start + 1);
      return c.body(stream as any, 206, headers);
    }
    headers['content-length'] = String(b.size);
    return c.body(stream as any, 200, headers);
  };

  // Hono dispatches HEAD to GET handlers and strips the body; check c.req.method
  // so HEAD is answered from SQLite metadata with zero storage egress (REV 2.1).
  r.get('/:hb', (c) => serve(c, c.req.method === 'HEAD'));

  r.delete('/:hb', async (c) => {
    const hb = c.req.param('hb') ?? '';
    const parsed = splitHashExt(hb);
    if (!parsed) throw Errors.notFound('unrecognised path');
    const { hash } = parsed;
    const now = Math.floor(Date.now() / 1000);

    const auth = await requireAuth({
      header: c.req.header('authorization'),
      verb: 'delete',
      hash, // path hash = signed binding
      now,
      authTtlMax: config.authTtlMax,
      listTtlMax: config.listTtlMax,
      resolver,
      kv,
      replayGuard: true,
    });

    const del = db.deleteOwner(hash, auth.username, now);
    if (del.status === 'not_found') throw Errors.notFound();
    if (del.status === 'quarantined') throw Errors.forbidden('evidence hold (quarantined)');
    if (del.status === 'deleted') throw Errors.blobDeleted();
    if (del.status === 'not_owner') throw Errors.forbidden('not an owner of this blob');

    if (del.status === 'removed_last') {
      await store.del(hash);
      await purge(purgeUrls(config.publicBaseUrl, hash, del.blob!.ext));
      return c.json({ deleted: true, sha256: hash }, 200, jsonCorsHeaders);
    }
    return c.json(
      { deleted: false, sha256: hash, remainingOwners: del.remaining },
      200,
      jsonCorsHeaders,
    );
  });

  r.all('/:hb', (c) => {
    if (!splitHashExt(c.req.param('hb') ?? '')) throw Errors.notFound('unrecognised path');
    return methodNotAllowed('GET, HEAD, DELETE, OPTIONS')(c);
  });

  return r;
}
