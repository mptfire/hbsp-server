import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import bunyan from 'bunyan';
import { serve } from '@hono/node-server';
import { loadConfig, resolveDataDir, VERSION } from './config.js';
import { createApp } from './index.js';
import { MemoryKV, createRedisKV } from './kv/index.js';
import { createStoreFromEnv } from './storage/store.js';
import { Db } from './db/sqlite.js';
import { cachedResolver, createDhiveResolver } from './auth/verify.js';
import { Blacklist } from './policy/blacklist.js';
import { createPurge } from './purge/cloudflare.js';

const log = bunyan.createLogger({ name: 'hbsp-server', level: (process.env.LOG_LEVEL as any) ?? 'info' });

async function main(): Promise<void> {
  const cfg = loadConfig();
  const dataDir = resolveDataDir(process.env);
  mkdirSync(dataDir, { recursive: true });

  // KV: Redis when configured; in-memory otherwise (ephemeral by design — §5)
  let kv;
  if (process.env.REDIS_URL) {
    kv = await createRedisKV(process.env.REDIS_URL, log);
    log.info('kv: redis');
  } else {
    kv = new MemoryKV();
    log.warn('kv: in-memory (REDIS_URL not set) — quotas/caches are ephemeral');
  }

  // Storage: S3-compatible when configured; local filesystem otherwise
  const { store, kind, detail } = createStoreFromEnv(dataDir, process.env);
  if (kind === 's3') {
    log.info({ bucket: detail }, 'store: s3');
  } else {
    log.info({ dir: detail }, 'store: local filesystem');
  }

  const db = new Db(join(dataDir, 'hbsp.db'));

  const rpcUrls = (process.env.RPC_URLS ?? 'https://api.hive.blog,https://api.deathwing.me,https://api.openhive.network')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const resolver = cachedResolver(createDhiveResolver(rpcUrls), kv);

  const blacklist = new Blacklist(
    (process.env.BLACKLIST_URLS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    process.env.BLACKLIST_LOCAL_DIR ?? join(dataDir, 'blacklist-local'),
    log,
  );
  await blacklist.refresh();
  setInterval(() => void blacklist.refresh().catch(() => {}), 5 * 60 * 1000).unref();
  process.on('SIGHUP', () => {
    log.info('SIGHUP received — refreshing blacklists');
    void blacklist.refresh().catch(() => {});
  });

  const purge = createPurge({
    cfZoneId: process.env.CF_ZONE_ID,
    cfToken: process.env.CF_TOKEN,
    log,
  });

  const app = createApp({ kv, store, db, resolver, blacklist, purge, config: cfg });

  const port = Number(process.env.PORT ?? 8088);
  const hostname = process.env.HOST ?? '127.0.0.1';
  serve({ fetch: app.fetch, port, hostname }, (info) => {
    log.info({ host: hostname, port: info.port, version: VERSION }, 'hbsp-server listening');
  });
}

main().catch((e) => {
  log.fatal(e, 'startup failed');
  process.exit(1);
});
