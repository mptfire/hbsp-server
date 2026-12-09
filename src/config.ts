import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

export const VERSION = '0.1.0';
export const PROTOCOL = 'hbsp';

export interface HbspConfig {
  publicBaseUrl: string;
  version: string;
  /** spec §3.4 gates */
  repMin: number;
  quotaWeekly: number;
  burstPerMin: number;
  maxBytes: number;
  authTtlMax: number;
  listTtlMax: number;
  /** serve status for blacklisted/quarantined blobs: 451 (default) or 404 */
  legalServeStatus: number;
  /** optional Hive account allowlist (null = open to all accounts meeting rep/blacklist gates) */
  allowedAccounts: Set<string> | null;
}

function int(v: string | undefined, def: number): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : def;
}

export function parseAllowlist(v: string | undefined): Set<string> | null {
  if (!v) return null;
  const items = v
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return items.length > 0 ? new Set(items) : null;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): HbspConfig {
  const port = int(env.PORT, 8088);
  return {
    publicBaseUrl: (env.PUBLIC_BASE_URL ?? `http://localhost:${port}`).replace(/\/+$/, ''),
    version: VERSION,
    repMin: int(env.REP_MIN, 10),
    quotaWeekly: int(env.QUOTA_WEEKLY, 700),
    burstPerMin: int(env.BURST_PER_MIN, 60),
    maxBytes: int(env.MAX_BYTES, 20 * 1024 * 1024),
    authTtlMax: int(env.AUTH_TTL_MAX, 86400),
    listTtlMax: int(env.LIST_TTL_MAX, 900),
    legalServeStatus: int(env.LEGAL_SERVE_STATUS, 451),
    allowedAccounts: parseAllowlist(env.ALLOWED_ACCOUNTS),
  };
}

/**
 * Data-dir resolution (contract REV 2.1): containers use /data (pre-created,
 * node-owned in the image, volume-mounted in compose); host dev falls back to
 * ./data when /data is not writable.
 */
export function resolveDataDir(env: NodeJS.ProcessEnv = process.env): string {
  if (env.HBSP_DATA_DIR) return resolve(env.HBSP_DATA_DIR);
  try {
    mkdirSync('/data', { recursive: true });
    return '/data';
  } catch {
    return resolve(join(process.cwd(), 'data'));
  }
}
