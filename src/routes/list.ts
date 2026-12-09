import { Hono } from 'hono';
import { requireAuth } from '../auth/guard.js';
import { Errors } from '../util/errors.js';
import { buildDescriptor } from '../util/descriptor.js';
import { ACCOUNT_RE } from '../util/hex.js';
import { jsonCorsHeaders, methodNotAllowed, optionsHandler } from './blobHeaders.js';
import type { Deps } from '../index.js';

/** GET /list/<account> — auth-only (Q2), cross-account 403 (F-08), REV 2.1. */
export function listRoute(deps: Deps) {
  const r = new Hono();
  const { db, config, kv, resolver } = deps;

  r.on('OPTIONS', '/list/:account', optionsHandler('GET, OPTIONS'));

  r.get('/list/:account', async (c) => {
    const account = c.req.param('account') ?? '';
    if (!ACCOUNT_RE.test(account)) throw Errors.notFound('unrecognised path');
    const now = Math.floor(Date.now() / 1000);

    const auth = await requireAuth({
      header: c.req.header('authorization'),
      verb: 'list',
      hash: '-', // no blob binding
      now,
      authTtlMax: config.authTtlMax,
      listTtlMax: config.listTtlMax,
      resolver,
      kv,
      replayGuard: false, // read-only verb; 15-min expiry caps harvest instead
      allowedAccounts: config.allowedAccounts,
    });

    if (auth.username !== account) {
      throw Errors.forbidden('list tokens are bound to their own account');
    }

    const limitRaw = Number(c.req.query('limit') ?? '50');
    const offsetRaw = Number(c.req.query('offset') ?? '0');
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(1, Math.floor(limitRaw)), 100) : 50;
    const offset = Number.isFinite(offsetRaw) ? Math.max(0, Math.floor(offsetRaw)) : 0;

    const rows = db.listForAccount(account, limit, offset);
    const descriptors = rows.map((r: (typeof rows)[number]) =>
      buildDescriptor(config.publicBaseUrl, {
        sha256: r.sha256,
        size: r.size,
        mime: r.mime,
        ext: r.ext,
        uploaded: r.uploaded_at,
        user: account,
      }),
    );
    return c.json(descriptors, 200, jsonCorsHeaders);
  });

  r.all('/list/:account', (c) => {
    if (!ACCOUNT_RE.test(c.req.param('account') ?? '')) throw Errors.notFound('unrecognised path');
    return methodNotAllowed('GET, OPTIONS')(c);
  });

  return r;
}
