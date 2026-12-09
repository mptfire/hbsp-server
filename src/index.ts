import { Hono } from 'hono';
import type { KV } from './kv/index.js';
import type { BlobStore } from './storage/store.js';
import type { Db } from './db/sqlite.js';
import type { AccountResolver } from './auth/verify.js';
import type { Blacklist } from './policy/blacklist.js';
import type { PurgeFn } from './purge/cloudflare.js';
import type { HbspConfig } from './config.js';
import { HttpError } from './util/errors.js';
import { ALLOW_HEADERS } from './routes/blobHeaders.js';
import { uploadRoute } from './routes/upload.js';
import { blobRoutes } from './routes/blob.js';
import { listRoute } from './routes/list.js';
import { healthRoute } from './routes/health.js';

export interface Deps {
  kv: KV;
  store: BlobStore;
  db: Db;
  resolver: AccountResolver;
  blacklist: Blacklist;
  purge: PurgeFn;
  config: HbspConfig;
}

/** Error-path headers (spec §2.4 REV 2.1): X-Reason + no-store + CORS everywhere. */
export function errorHeaders(reason?: string): Record<string, string> {
  const h: Record<string, string> = {
    'access-control-allow-origin': '*',
    'access-control-allow-headers': ALLOW_HEADERS,
    'access-control-expose-headers': 'X-Reason, Allow',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  };
  if (reason) h['x-reason'] = reason;
  return h;
}

export function createApp(deps: Deps): Hono {
  const app = new Hono();

  app.onError((err, c) => {
    const he =
      err instanceof HttpError
        ? err
        : new HttpError(503, 'hbsp:upstream-unavailable', err instanceof Error ? err.message : 'internal error');
    const headers = errorHeaders(he.reason);
    if (he.status === 429) headers['retry-after'] = '3600'; // window hint (spec §2.4)
    return c.json({ error: he.reason }, he.status as any, headers);
  });

  app.notFound((c) => c.json({ error: 'hbsp:blob-not-found' }, 404, errorHeaders('hbsp:blob-not-found')));

  app.route('/', healthRoute(deps));
  app.route('/', uploadRoute(deps));
  app.route('/', listRoute(deps));
  app.route('/', blobRoutes(deps));

  return app;
}
