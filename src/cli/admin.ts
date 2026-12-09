import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import bunyan from 'bunyan';
import { loadConfig, resolveDataDir } from '../config.js';
import { Db } from '../db/sqlite.js';
import { createStoreFromEnv, type BlobStore } from '../storage/store.js';
import { createPurge, type PurgeFn } from '../purge/cloudflare.js';
import { purgeUrls } from '../routes/blob.js';
import { ACCOUNT_RE, HASH_RE } from '../util/hex.js';
import { Blacklist } from '../policy/blacklist.js';

export interface AdminDeps {
  db: Db;
  store: BlobStore;
  purge: PurgeFn;
  publicBaseUrl: string;
  blacklistLocalDir: string;
  blacklistUrls?: string[];
  now?: () => number;
}

interface OverridePayload {
  accounts: string[];
  images: string[];
  domains: string[];
  updated: string;
  version: number;
}

function overridePath(dir: string): string {
  return join(dir, 'operator-override.json');
}

function readOverride(dir: string): OverridePayload {
  try {
    const raw = JSON.parse(readFileSync(overridePath(dir), 'utf8')) as Partial<OverridePayload>;
    return {
      accounts: Array.isArray(raw.accounts) ? raw.accounts.map(String) : [],
      images: Array.isArray(raw.images) ? raw.images.map(String) : [],
      domains: Array.isArray(raw.domains) ? raw.domains.map(String) : [],
      updated: typeof raw.updated === 'string' ? raw.updated : new Date(0).toISOString(),
      version: typeof raw.version === 'number' ? raw.version : 1,
    };
  } catch {
    return { accounts: [], images: [], domains: [], updated: new Date(0).toISOString(), version: 1 };
  }
}

function writeOverrideAtomic(dir: string, payload: OverridePayload): void {
  mkdirSync(dir, { recursive: true });
  const target = overridePath(dir);
  const tmp = join(dir, `operator-override.json.tmp.${process.pid}.${Date.now()}`);
  payload.updated = new Date().toISOString();
  writeFileSync(tmp, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  renameSync(tmp, target);
}

function mutateOverride(dir: string, fn: (ov: OverridePayload) => void): OverridePayload {
  const ov = readOverride(dir);
  fn(ov);
  writeOverrideAtomic(dir, ov);
  return ov;
}

function parseFlags(args: string[]): { positional: string[]; reason: string; purgeBlobs: boolean; quarantineBlobs: boolean; limit: number } {
  const positional: string[] = [];
  let reason = 'operator-action';
  let purgeBlobs = false;
  let quarantineBlobs = false;
  let limit = 50;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--reason' && i + 1 < args.length) {
      reason = args[++i];
    } else if (a === '--purge-blobs') {
      purgeBlobs = true;
    } else if (a === '--quarantine-blobs') {
      quarantineBlobs = true;
    } else if (a === '--limit' && i + 1 < args.length) {
      const n = Number(args[++i]);
      if (Number.isFinite(n) && n > 0) limit = Math.min(Math.floor(n), 500);
    } else if (a.startsWith('-')) {
      throw new Error(`unknown flag: ${a}`);
    } else {
      positional.push(a);
    }
  }
  return { positional, reason, purgeBlobs, quarantineBlobs, limit };
}

/** Local moderation CLI entrypoint (E-04 — no HTTP admin surface). */
export async function runAdmin(argv: string[], deps: AdminDeps): Promise<unknown> {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h') {
    throw new Error(
      'usage: hbsp-admin <inspect|quarantine|takedown|ban-account|unban|audit> <target> [--reason "..."] [--purge-blobs|--quarantine-blobs] [--limit N]',
    );
  }
  const { positional, reason, purgeBlobs, quarantineBlobs, limit } = parseFlags(rest);
  const now = (deps.now ?? (() => Math.floor(Date.now() / 1000)))();

  if (cmd === 'audit') {
    return { entries: deps.db.recentAudit(limit) };
  }

  const targetRaw = positional[0];
  if (!targetRaw) throw new Error(`missing target for ${cmd}`);
  const target = targetRaw.trim().toLowerCase();

  if (cmd === 'inspect') {
    const bl = new Blacklist(deps.blacklistUrls ?? [], deps.blacklistLocalDir, { warn: () => {} });
    await bl.refresh();
    if (HASH_RE.test(target)) {
      const blob = deps.db.getBlob(target) ?? null;
      const owners = deps.db.getOwners(target);
      const sizeInStore = await deps.store.sizeOf(target);
      return { kind: 'blob', sha256: target, blob, owners, sizeInStore, blacklisted: bl.isHashBlocked(target) };
    }
    if (ACCOUNT_RE.test(target)) {
      const hashes = deps.db.listAllHashesForAccount(target);
      return { kind: 'account', account: target, blacklisted: bl.accounts.has(target), blobCount: hashes.length, hashes };
    }
    throw new Error(`target must be a 64-char sha256 or valid Hive account: ${target}`);
  }

  if (cmd === 'quarantine') {
    if (!HASH_RE.test(target)) throw new Error('quarantine requires a 64-char lowercase hex sha256');
    const row = deps.db.quarantineBlob(target, now, reason);
    mutateOverride(deps.blacklistLocalDir, (ov) => {
      if (!ov.images.includes(target)) ov.images.push(target);
    });
    const urls = purgeUrls(deps.publicBaseUrl, target, row?.ext ?? null);
    await deps.purge(urls);
    return { action: 'quarantine', sha256: target, status: row?.status ?? 'not_in_db', purgedUrls: urls, reason };
  }

  if (cmd === 'takedown') {
    if (!HASH_RE.test(target)) throw new Error('takedown requires a 64-char lowercase hex sha256');
    const prev = deps.db.takedownBlob(target, now, reason);
    await deps.store.del(target);
    mutateOverride(deps.blacklistLocalDir, (ov) => {
      if (!ov.images.includes(target)) ov.images.push(target);
    });
    const urls = purgeUrls(deps.publicBaseUrl, target, prev?.ext ?? null);
    await deps.purge(urls);
    return { action: 'takedown', sha256: target, deletedFromStore: true, purgedUrls: urls, reason };
  }

  if (cmd === 'ban-account') {
    if (!ACCOUNT_RE.test(target)) throw new Error(`invalid Hive account: ${target}`);
    if (purgeBlobs && quarantineBlobs) throw new Error('use either --purge-blobs or --quarantine-blobs, not both');
    mutateOverride(deps.blacklistLocalDir, (ov) => {
      if (!ov.accounts.includes(target)) ov.accounts.push(target);
    });
    deps.db.logAudit('ban-account', target, reason, now);
    const hashes = deps.db.listAllHashesForAccount(target);
    const affected: Array<{ sha256: string; result: string }> = [];

    if (purgeBlobs) {
      for (const h of hashes) {
        const res = deps.db.deleteOwner(h, target, now);
        if (res.status === 'removed_last') {
          await deps.store.del(h);
          await deps.purge(purgeUrls(deps.publicBaseUrl, h, res.blob?.ext ?? null));
          affected.push({ sha256: h, result: 'deleted_and_purged' });
        } else {
          affected.push({ sha256: h, result: `${res.status}_kept_for_co_owners` });
        }
      }
    } else if (quarantineBlobs) {
      for (const h of hashes) {
        const row = deps.db.quarantineBlob(h, now, `account-ban: ${reason}`);
        mutateOverride(deps.blacklistLocalDir, (ov) => {
          if (!ov.images.includes(h)) ov.images.push(h);
        });
        await deps.purge(purgeUrls(deps.publicBaseUrl, h, row?.ext ?? null));
        affected.push({ sha256: h, result: 'quarantined_and_purged' });
      }
    }
    return { action: 'ban-account', account: target, affected, reason };
  }

  if (cmd === 'unban') {
    if (HASH_RE.test(target)) {
      mutateOverride(deps.blacklistLocalDir, (ov) => {
        ov.images = ov.images.filter((h) => h.toLowerCase() !== target);
      });
      deps.db.logAudit('unban-hash', target, reason, now);
      return { action: 'unban', kind: 'hash', sha256: target, reason };
    }
    if (ACCOUNT_RE.test(target)) {
      mutateOverride(deps.blacklistLocalDir, (ov) => {
        ov.accounts = ov.accounts.filter((a) => a.toLowerCase() !== target);
      });
      deps.db.logAudit('unban-account', target, reason, now);
      return { action: 'unban', kind: 'account', account: target, reason };
    }
    throw new Error(`target must be a 64-char sha256 or valid Hive account: ${target}`);
  }

  throw new Error(`unknown command: ${cmd}`);
}

async function cliMain(): Promise<void> {
  const cfg = loadConfig();
  const dataDir = resolveDataDir(process.env);
  const log = bunyan.createLogger({ name: 'hbsp-admin', level: (process.env.LOG_LEVEL as any) ?? 'warn' });
  const db = new Db(join(dataDir, 'hbsp.db'));
  try {
    const { store } = createStoreFromEnv(dataDir, process.env);
    const purge = createPurge({
      cfZoneId: process.env.CF_ZONE_ID,
      cfToken: process.env.CF_TOKEN,
      log,
    });
    const blacklistLocalDir = process.env.BLACKLIST_LOCAL_DIR ?? join(dataDir, 'blacklist-local');
    const blacklistUrls = (process.env.BLACKLIST_URLS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    const out = await runAdmin(process.argv.slice(2), {
      db,
      store,
      purge,
      publicBaseUrl: cfg.publicBaseUrl,
      blacklistLocalDir,
      blacklistUrls,
    });
    process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  } finally {
    db.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  cliMain().catch((e) => {
    process.stderr.write(`hbsp-admin error: ${e?.message ?? String(e)}\n`);
    process.exit(1);
  });
}
