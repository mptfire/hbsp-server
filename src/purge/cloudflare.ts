/**
 * Cache-purge contract (spec §7.2 / F-06 / E-01): takedowns, deletes and
 * quarantines MUST purge `/<sha256>` + canonical `.<ext>` from the CDN edge —
 * otherwise `immutable` caching keeps serving blocked blobs. When Cloudflare
 * credentials are configured the purge API is called; otherwise the URLs are
 * logged so operators can purge manually.
 */
export type PurgeFn = (urls: string[]) => Promise<void>;

export function createPurge(
  cfg: { cfZoneId?: string; cfToken?: string; log?: { info: (m: string) => void; warn: (m: string) => void } },
): PurgeFn {
  const log = cfg.log ?? console;
  return async (urls: string[]): Promise<void> => {
    if (!cfg.cfZoneId || !cfg.cfToken) {
      log.info(`purge skipped (no Cloudflare config) — purge manually: ${urls.join(', ')}`);
      return;
    }
    try {
      const res = await fetch(`https://api.cloudflare.com/client/v4/zones/${cfg.cfZoneId}/purge_cache`, {
        method: 'POST',
        signal: AbortSignal.timeout(10_000),
        headers: {
          authorization: `Bearer ${cfg.cfToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ files: urls }),
      });
      const j = (await res.json().catch(() => ({}))) as { success?: boolean; errors?: unknown[] };
      if (!res.ok || !j.success) {
        log.warn(`cloudflare purge failed: HTTP ${res.status} ${JSON.stringify(j.errors ?? [])}`);
      }
    } catch (e: any) {
      log.warn(`cloudflare purge error: ${e?.message}`);
    }
  };
}
