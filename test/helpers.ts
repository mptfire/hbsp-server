import { PrivateKey } from '@hiveio/dhive';
import { createHash } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp, type Deps } from '../src/index.js';
import { MemoryKV, type KV } from '../src/kv/index.js';
import { LocalFsStore } from '../src/storage/store.js';
import { Db } from '../src/db/sqlite.js';
import { Blacklist } from '../src/policy/blacklist.js';
import { sha256Hex } from '../src/util/hex.js';
import { Errors } from '../src/util/errors.js';
import type { AccountResolver } from '../src/auth/verify.js';
import type { HbspConfig } from '../src/config.js';

export interface Fixture {
  name: string;
  priv: PrivateKey;
  pub: string;
  repRaw: string;
}

const silentLog = { warn: () => {}, info: () => {} };

export function makeFixtures(): Record<string, Fixture> {
  const spec: Array<[string, string]> = [
    ['alice', '0'], // raw 0 → display 25 → PASS (new-account trap, F-09)
    ['bob', '0'],
    ['midrep', '-10000000000'], // -10^10 → display 16 → PASS
    ['lowrep', '-100000000000'], // -10^11 → display 7 → 403
  ];
  const fx: Record<string, Fixture> = {};
  for (const [name, repRaw] of spec) {
    const priv = PrivateKey.fromLogin(name, 'hbsp-test-secret', 'posting');
    fx[name] = { name, priv, pub: priv.createPublic().toString(), repRaw };
  }
  return fx;
}

export function fixtureResolver(fx: Record<string, Fixture>): AccountResolver {
  return async (account: string) => {
    const f = fx[account];
    if (!f) throw Errors.authInvalid('unknown account');
    return {
      posting: { key_auths: [[f.pub, 1]], weight_threshold: 1 },
      reputation: f.repRaw,
    };
  };
}

export interface TestApp {
  app: ReturnType<typeof createApp>;
  kv: KV;
  db: Db;
  store: LocalFsStore;
  blacklist: Blacklist;
  purgeCalls: string[][];
  dir: string;
  config: HbspConfig;
}

export function makeTestApp(
  fx: Record<string, Fixture>,
  opts: {
    quotaWeekly?: number;
    burstPerMin?: number;
    maxBytes?: number;
    repMin?: number;
    publicBaseUrl?: string;
    legalServeStatus?: number;
    resolver?: AccountResolver;
    allowedAccounts?: string[];
  } = {},
): TestApp {
  const dir = mkdtempSync(join(tmpdir(), 'hbsp-test-'));
  const kv = new MemoryKV();
  const store = new LocalFsStore(join(dir, 'store'));
  const db = new Db(join(dir, 'hbsp.db'));
  const blacklist = new Blacklist([], join(dir, 'bl-local'), silentLog);
  const purgeCalls: string[][] = [];
  const purge = async (urls: string[]) => {
    purgeCalls.push(urls);
  };
  const config: HbspConfig = {
    publicBaseUrl: opts.publicBaseUrl ?? 'https://cdn.test',
    version: '0.1.0-test',
    repMin: opts.repMin ?? 10,
    quotaWeekly: opts.quotaWeekly ?? 700,
    burstPerMin: opts.burstPerMin ?? 1_000_000, // burst off unless a test opts in
    maxBytes: opts.maxBytes ?? 20 * 1024 * 1024,
    authTtlMax: 86400,
    listTtlMax: 900,
    legalServeStatus: opts.legalServeStatus ?? 451,
    allowedAccounts: opts.allowedAccounts ? new Set(opts.allowedAccounts.map((s) => s.toLowerCase())) : null,
  };
  const deps: Deps = { kv, store, db, resolver: opts.resolver ?? fixtureResolver(fx), blacklist, purge, config };
  return { app: createApp(deps), kv, db, store, blacklist, purgeCalls, dir, config };
}

export function signMsg(fx: Record<string, Fixture>, verb: string, hash: string, expiry: number, account: string): string {
  const msg = `hbsp:v1:${verb}:${hash}:${expiry}:${account}`;
  const digest = createHash('sha256').update(msg, 'utf8').digest();
  // This is byte-for-byte the requestSignBuffer algorithm (SHA-256 of the UTF-8
  // message → secp256k1 recoverable signature → 130-char hex).
  return fx[account].priv.sign(digest).toString();
}

export function authHeader(account: string, expiry: number, sig: string): string {
  return `Hive username=${account} expiry=${expiry} sig=${sig}`;
}

export interface UploadOpts {
  hashClaim?: string;
  ct?: string;
  omitBinding?: boolean;
}

export async function upload(
  app: ReturnType<typeof createApp>,
  fx: Record<string, Fixture>,
  account: string,
  data: Buffer,
  o: UploadOpts = {},
): Promise<Response> {
  const hash = o.hashClaim ?? sha256Hex(data);
  // jitter: same-second re-uploads would otherwise mint an identical signature
  // and trip the single-use replay guard (working as designed)
  const expiry = Math.floor(Date.now() / 1000) + 600 + Math.floor(Math.random() * 240);
  const sig = signMsg(fx, 'upload', hash, expiry, account);
  const headers: Record<string, string> = { authorization: authHeader(account, expiry, sig) };
  if (!o.omitBinding) headers['x-sha-256'] = hash;
  if (o.ct) headers['content-type'] = o.ct;
  return app.request('/upload', { method: 'PUT', headers, body: new Uint8Array(data) });
}

export const PNG_BYTES: Buffer = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), // PNG signature
  Buffer.from([0x00, 0x00, 0x00, 0x0d]), // IHDR length
  Buffer.from('IHDR'),
  Buffer.from([0x00, 0x00, 0x00, 0x01]), // width 1
  Buffer.from([0x00, 0x00, 0x00, 0x01]), // height 1
  Buffer.from([0x08, 0x06, 0x00, 0x00, 0x00]), // depth/color/compression/filter/interlace
  Buffer.from([0x1f, 0x15, 0xc4, 0x89]), // CRC
  Buffer.alloc(40, 0x77), // tail so Range tests have room
]); // NOTE: file-type v21 validates IHDR — a bare magic header is NOT detected as PNG

export const PLAIN_BYTES: Buffer = Buffer.from('the quick brown fox jumps over the lazy dog', 'utf8');

// Minimal JFIF JPEG header + EOI marker (sniffed as image/jpeg → canonical ext .jpg)
export const JPEG_BYTES: Buffer = Buffer.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
  0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9,
]);

export { sha256Hex };
