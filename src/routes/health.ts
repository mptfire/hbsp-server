import { Hono } from 'hono';
import type { Deps } from '../index.js';
import { VERSION, PROTOCOL } from '../config.js';
import { INDEX_HTML, STYLE_CSS, APP_JS } from '../ui/assets.js';
import { jsonCorsHeaders, methodNotAllowed, optionsHandler } from './blobHeaders.js';

const UI_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

function buildDiscovery(deps: Deps) {
  const now = Math.floor(Date.now() / 1000);
  return {
    ok: true,
    name: 'hbsp-server',
    protocol: PROTOCOL,
    version: VERSION,
    caps: ['upload', 'delete', 'list'],
    stats: deps.db.getStats(now),
    info: {
      maxBytes: deps.config.maxBytes,
      authRequired: true,
      authMethod: deps.config.allowedAccounts ? 'Hive Posting Key (Allowlist)' : 'Hive Posting Key',
      restricted: Boolean(deps.config.allowedAccounts),
      acceptedTypes: '*',
      repMin: deps.config.repMin,
      quotaWeekly: deps.config.quotaWeekly,
      mediaOptimization: false,
    },
  };
}

export function healthRoute(deps: Deps) {
  const r = new Hono();

  r.on('OPTIONS', '/', optionsHandler('GET, OPTIONS'));
  r.on('OPTIONS', '/.well-known/hbsp.json', optionsHandler('GET, OPTIONS'));
  r.on('OPTIONS', '/_ui/style.css', optionsHandler('GET, OPTIONS'));
  r.on('OPTIONS', '/_ui/app.js', optionsHandler('GET, OPTIONS'));

  r.get('/', (c) => {
    const accept = c.req.header('accept') ?? '';
    if (/text\/html/i.test(accept)) {
      return c.html(INDEX_HTML, 200, {
        'content-security-policy': UI_CSP,
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'cache-control': 'no-cache',
      });
    }
    return c.json(buildDiscovery(deps), 200, { ...jsonCorsHeaders, 'cache-control': 'no-store' });
  });

  r.get('/.well-known/hbsp.json', (c) =>
    c.json(buildDiscovery(deps), 200, { ...jsonCorsHeaders, 'cache-control': 'no-store' }),
  );

  r.get('/_ui/style.css', (c) =>
    c.body(STYLE_CSS, 200, {
      'content-type': 'text/css; charset=utf-8',
      'x-content-type-options': 'nosniff',
      'cache-control': 'no-cache',
    }),
  );

  r.get('/_ui/app.js', (c) =>
    c.body(APP_JS, 200, {
      'content-type': 'application/javascript; charset=utf-8',
      'x-content-type-options': 'nosniff',
      'cache-control': 'no-cache',
    }),
  );

  r.all('/', methodNotAllowed('GET, OPTIONS'));
  r.all('/.well-known/hbsp.json', methodNotAllowed('GET, OPTIONS'));
  r.all('/_ui/style.css', methodNotAllowed('GET, OPTIONS'));
  r.all('/_ui/app.js', methodNotAllowed('GET, OPTIONS'));

  return r;
}
