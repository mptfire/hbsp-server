export const ALLOW_HEADERS = 'Authorization, Content-Type, X-SHA-256, Range, If-None-Match, X-Content-Length, X-Content-Type';

/** Shared CORS headers for JSON success responses (spec §2.1 / F-05). */
export const jsonCorsHeaders: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-expose-headers': 'X-Reason, Allow',
};

/** Immutable blob response headers (§2.1) + shared OPTIONS discovery (§2.3). */
export function blobHeaders(mime: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    'cache-control': 'public, max-age=31536000, immutable',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': ALLOW_HEADERS,
    'access-control-expose-headers': 'X-Reason, Allow',
    'x-content-type-options': 'nosniff',
    'accept-ranges': 'bytes',
    'content-security-policy': "default-src 'none'; media-src 'self'; sandbox",
    'cross-origin-resource-policy': 'cross-origin',
    'content-type': mime,
    ...extra,
  };
}

export function optionsHandler(allow: string) {
  return (c: any) =>
    c.body(null, 204, {
      allow,
      'access-control-allow-origin': '*',
      'access-control-allow-methods': allow,
      'access-control-allow-headers': ALLOW_HEADERS,
      'access-control-max-age': '86400',
      'access-control-expose-headers': 'Allow, X-Reason',
    });
}

export function etagMatches(header: string | undefined, hash: string): boolean {
  if (!header) return false;
  const trimmed = header.trim();
  if (trimmed === '*') return true;
  const target = `"${hash}"`;
  return trimmed
    .split(',')
    .map((part) => part.trim().replace(/^W\//i, ''))
    .some((tag) => tag === target);
}

/** Spec §2.3: unsupported-but-known method → 405 + current Allow + X-Reason + no-store. */
export function methodNotAllowed(allow: string) {
  return (c: any) =>
    c.json({ error: 'hbsp:method-not-allowed' }, 405, {
      allow,
      'x-reason': 'hbsp:method-not-allowed',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*',
      'access-control-expose-headers': 'X-Reason, Allow',
      'x-content-type-options': 'nosniff',
    });
}

export function parseRange(
  header: string | undefined,
  size: number,
): { start: number; end: number } | 'unsat' | null {
  if (!header) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
  if (!m) return null; // malformed → ignore (serve full representation)
  const [, s, e] = m;
  if (s === '' && e === '') return null;
  if (s === '') {
    const suffix = Number(e);
    if (size === 0 || suffix === 0) return 'unsat';
    return { start: Math.max(0, size - suffix), end: size - 1 };
  }
  const start = Number(s);
  if (start >= size) return 'unsat';
  const end = e === '' ? size - 1 : Math.min(Number(e), size - 1);
  if (end < start) return null;
  return { start, end };
}
