import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { makeFixtures, makeTestApp, upload, signMsg, authHeader, PNG_BYTES, PLAIN_BYTES, JPEG_BYTES, sha256Hex, type TestApp } from './helpers.js';
import { createApp } from '../src/index.js';
import { MemoryKV } from '../src/kv/index.js';
import { LocalFsStore } from '../src/storage/store.js';
import { Db } from '../src/db/sqlite.js';
import { Errors } from '../src/util/errors.js';
import { fixtureResolver } from './helpers.js';
import type { BlobDescriptor } from '../src/util/descriptor.js';

let fx: ReturnType<typeof makeFixtures>;
let t: TestApp;
/** canonical PNG blob — uploaded ONCE, unique per run (replay-guard safe) */
let canonical: { hash: string; desc: BlobDescriptor };

const uniq = (tag: string, base: Buffer): Buffer =>
  Buffer.concat([base, Buffer.from(` ${tag}-${Date.now()}-${Math.random().toString(36).slice(2)}`)]);

const now = () => Math.floor(Date.now() / 1000);
const expIn = (s: number) => Math.floor(Date.now() / 1000) + s;

before(async () => {
  fx = makeFixtures();
  t = makeTestApp(fx);
  const data = uniq('canonical', PNG_BYTES); // real PNG (magic + IHDR) → sniffed image/png
  const res = await upload(t.app, fx, 'alice', data);
  assert.equal(res.status, 201, 'canonical upload');
  canonical = { hash: sha256Hex(data), desc: (await res.json()) as BlobDescriptor };
});

async function get(path: string, range?: string): Promise<Response> {
  const headers: Record<string, string> = {};
  if (range) headers['range'] = range;
  return t.app.request(path, { method: 'GET', headers });
}

async function head(path: string): Promise<Response> {
  return t.app.request(path, { method: 'HEAD' });
}

async function delBlob(account: string, hash: string): Promise<Response> {
  const expiry = expIn(600);
  const sig = signMsg(fx, 'delete', hash, expiry, account);
  return t.app.request(`/${hash}`, {
    method: 'DELETE',
    headers: { authorization: authHeader(account, expiry, sig) },
  });
}

async function listOwn(account: string): Promise<Response> {
  const expiry = expIn(60);
  const sig = signMsg(fx, 'list', '-', expiry, account);
  return t.app.request(`/list/${account}`, {
    method: 'GET',
    headers: { authorization: authHeader(account, expiry, sig) },
  });
}

describe('AC#2 — upload round-trip (Keychain/Fire Hive Login signing algorithm)', () => {
  it('201 with content-addressed descriptor; user = caller; MIME sniffed from bytes', async () => {
    const data = uniq('ac2', PNG_BYTES);
    const res = await upload(t.app, fx, 'alice', data, { ct: 'text/html' });
    assert.equal(res.status, 201);
    const d = (await res.json()) as BlobDescriptor;
    assert.equal(d.sha256, sha256Hex(data));
    assert.equal(d.user, 'alice');
    assert.equal(d.type, 'image/png'); // sniff beats client content-type
    assert.equal(d.size, data.length);
    assert.ok(d.url.startsWith('https://cdn.test/'));
    assert.ok(d.url.endsWith('.png'));
  });
  it('X-SHA-256 binding is mandatory (server reconstructs the signed message)', async () => {
    const res = await upload(t.app, fx, 'alice', uniq('nobind', PNG_BYTES), { omitBinding: true });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-reason'), 'hbsp:auth-invalid');
  });
  it('missing Authorization → hbsp:hive-auth-required', async () => {
    const data = uniq('noauth', PNG_BYTES);
    const res = await t.app.request('/upload', {
      method: 'PUT',
      headers: { 'x-sha-256': sha256Hex(data) },
      body: new Uint8Array(data),
    });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-reason'), 'hbsp:hive-auth-required');
  });
  it('body hash ≠ signed hash → 409 hbsp:hash-mismatch', async () => {
    const data = uniq('mismatch', PNG_BYTES);
    const res = await upload(t.app, fx, 'alice', data, { hashClaim: sha256Hex(PLAIN_BYTES) });
    assert.equal(res.status, 409);
    assert.equal(res.headers.get('x-reason'), 'hbsp:hash-mismatch');
  });
  it('rep gate: -10^11 account → 403 reputation-too-low; -10^10 → passes (F-09)', async () => {
    const bad = await upload(t.app, fx, 'lowrep', uniq('lowrep', PLAIN_BYTES));
    assert.equal(bad.status, 403);
    assert.equal(bad.headers.get('x-reason'), 'hbsp:reputation-too-low');
    const good = await upload(t.app, fx, 'midrep', uniq('midrep', PLAIN_BYTES));
    assert.equal(good.status, 201);
  });
});

describe('AC#1 + AC#8 — read-compat wire conformance', () => {
  it('GET: immutable + CORS + nosniff + Accept-Ranges + CSP sandbox + CORP (F-05)', async () => {
    const res = await get(`/${canonical.hash}`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'image/png');
    assert.equal(res.headers.get('cache-control'), 'public, max-age=31536000, immutable');
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.equal(res.headers.get('access-control-expose-headers'), 'X-Reason, Allow');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('accept-ranges'), 'bytes');
    assert.equal(res.headers.get('content-security-policy'), "default-src 'none'; media-src 'self'; sandbox");
    assert.equal(res.headers.get('cross-origin-resource-policy'), 'cross-origin');
    const body = Buffer.from(await res.arrayBuffer());
    assert.equal(body.byteLength, canonical.desc.size);
    assert.equal(sha256Hex(body), canonical.hash);
  });

  it('HEAD from SQLite metadata: same headers, content-length, no body', async () => {
    const res = await head(`/${canonical.hash}`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-length'), String(canonical.desc.size));
    assert.equal(res.headers.get('content-type'), 'image/png');
    assert.equal((await res.arrayBuffer()).byteLength, 0);
  });

  it('OPTIONS discovery: 204 + Allow + CORS preflight headers (§2.3)', async () => {
    const res = await t.app.request(`/${canonical.hash}`, { method: 'OPTIONS' });
    assert.equal(res.status, 204);
    assert.match(res.headers.get('allow') ?? '', /GET/);
    assert.match(res.headers.get('allow') ?? '', /HEAD/);
    assert.match(res.headers.get('allow') ?? '', /DELETE/);
    assert.match(res.headers.get('allow') ?? '', /OPTIONS/);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.equal(res.headers.get('access-control-expose-headers'), 'Allow, X-Reason');
    assert.equal(res.headers.get('access-control-max-age'), '86400');
    const up = await t.app.request('/upload', { method: 'OPTIONS' });
    assert.match(up.headers.get('allow') ?? '', /PUT/);
  });

  it('Range: 206 + Content-Range slice; suffix range; unsatisfiable → 416', async () => {
    const r1 = await get(`/${canonical.hash}`, 'bytes=0-3');
    assert.equal(r1.status, 206);
    assert.equal(r1.headers.get('content-range'), `bytes 0-3/${canonical.desc.size}`);
    assert.equal((await r1.arrayBuffer()).byteLength, 4);
    const r2 = await get(`/${canonical.hash}`, 'bytes=-4');
    assert.equal(r2.status, 206);
    assert.equal((await r2.arrayBuffer()).byteLength, 4);
    const r3 = await get(`/${canonical.hash}`, `bytes=${canonical.desc.size}-`);
    assert.equal(r3.status, 416);
    assert.equal(r3.headers.get('content-range'), `bytes */${canonical.desc.size}`);
  });

  it('unknown blob → 404 + X-Reason + no-store + CORS (error path)', async () => {
    const res = await get(`/${'be'.repeat(32)}`);
    assert.equal(res.status, 404);
    assert.equal(res.headers.get('x-reason'), 'hbsp:blob-not-found');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
  });

  it('descriptor JSON parses against the shared shape (expected field names)', () => {
    for (const k of ['url', 'sha256', 'size', 'type', 'uploaded', 'user']) assert.ok(k in canonical.desc, k);
  });
});

describe('AC#3 + AC#11 — replay guard (E-02)', () => {
  it('replayed upload token → 401 hbsp:auth-replayed; fresh signature → 200 dedup', async () => {
    const data = uniq('replay', PLAIN_BYTES);
    const hash = sha256Hex(data);
    const expiry = expIn(600);
    const sig = signMsg(fx, 'upload', hash, expiry, 'alice');
    const h = { authorization: authHeader('alice', expiry, sig), 'x-sha-256': hash };
    const r1 = await t.app.request('/upload', { method: 'PUT', headers: h, body: new Uint8Array(data) });
    assert.equal(r1.status, 201);
    const r2 = await t.app.request('/upload', { method: 'PUT', headers: h, body: new Uint8Array(data) });
    assert.equal(r2.status, 401);
    assert.equal(r2.headers.get('x-reason'), 'hbsp:auth-replayed');
    const r3 = await upload(t.app, fx, 'alice', data); // fresh sig → dedup 200
    assert.equal(r3.status, 200);
  });
  it('list tokens beyond 15-minute window → 401', async () => {
    const expiry = expIn(1200); // > 900
    const sig = signMsg(fx, 'list', '-', expiry, 'alice');
    const res = await t.app.request('/list/alice', {
      method: 'GET',
      headers: { authorization: authHeader('alice', expiry, sig) },
    });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-reason'), 'hbsp:auth-invalid');
  });
});

describe('AC#4 — dedup: idempotent, uncharged, privacy-preserving', () => {
  it('bob re-uploads alice\u2019s blob → 200, user=bob, one stored object, bob uncharged', async () => {
    const data = uniq('dedup', PNG_BYTES);
    const rA = await upload(t.app, fx, 'alice', data);
    assert.equal(rA.status, 201);
    const rB = await upload(t.app, fx, 'bob', data);
    assert.equal(rB.status, 200);
    const d = (await rB.json()) as BlobDescriptor;
    assert.equal(d.user, 'bob'); // caller, never the prior uploader (REV 2.1)
    const storeDir = join(t.dir, 'store');
    const files = readdirSync(storeDir).filter((f) => f === d.sha256);
    assert.equal(files.length, 1); // exactly one content-addressed object for this hash
    assert.equal(await t.kv.zcard('hbsp:quota:bob'), 0); // dedup not charged (F-09)
  });
});

describe('AC#5 — quota (two-phase) + Retry-After', () => {
  let q: TestApp;
  before(() => {
    q = makeTestApp(fx, { quotaWeekly: 3, burstPerMin: 1_000_000 });
  });
  it('3 uploads pass, 4th → 429 + Retry-After', async () => {
    for (let i = 0; i < 3; i++) {
      const r = await upload(q.app, fx, 'alice', uniq(`quota${i}`, PLAIN_BYTES));
      assert.equal(r.status, 201, `upload ${i}`);
    }
    const r4 = await upload(q.app, fx, 'alice', uniq('quota-x', PLAIN_BYTES));
    assert.equal(r4.status, 429);
    assert.equal(r4.headers.get('x-reason'), 'hbsp:quota-exceeded');
    assert.ok(r4.headers.get('retry-after'), 'Retry-After header');
  });
});

describe('AC#6 — blacklists at ingest AND serve + refcounted DELETE (REV 2.1)', () => {
  it('pre-blacklisted hash → 403 at ingest (before body read)', async () => {
    const data = uniq('banned', PLAIN_BYTES);
    const hash = sha256Hex(data);
    t.blacklist.hashes.add(hash);
    const res = await upload(t.app, fx, 'alice', data, { hashClaim: hash });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('x-reason'), 'hbsp:blob-blacklisted');
  });

  it('serve-side: blacklisted active blob → 451 hbsp:blob-unavailable-legal', async () => {
    const res = await upload(t.app, fx, 'alice', uniq('takedown', PLAIN_BYTES));
    assert.equal(res.status, 201);
    const hash = ((await res.json()) as BlobDescriptor).sha256;
    t.blacklist.hashes.add(hash);
    const after = await get(`/${hash}`);
    assert.equal(after.status, 451);
    assert.equal(after.headers.get('x-reason'), 'hbsp:blob-unavailable-legal');
  });

  it('refcounted DELETE: co-owner delete keeps blob live; last-owner delete → 410 + purge', async () => {
    const data = uniq('refcount', PLAIN_BYTES);
    const hash = sha256Hex(data);
    const rA = await upload(t.app, fx, 'alice', data, { hashClaim: hash });
    const rB = await upload(t.app, fx, 'bob', data, { hashClaim: hash });
    assert.equal(rA.status, 201);
    assert.equal(rB.status, 200);
    const purgeBefore = t.purgeCalls.length;

    const dA = await delBlob('alice', hash);
    assert.equal(dA.status, 200);
    assert.deepEqual((await dA.json()) as any, { deleted: false, sha256: hash, remainingOwners: 1 });
    const still = await get(`/${hash}`);
    assert.equal(still.status, 200); // live for bob
    assert.equal(t.purgeCalls.length, purgeBefore); // no purge while owners remain

    const dB = await delBlob('bob', hash);
    assert.equal(dB.status, 200);
    assert.equal((await dB.json()).deleted, true);
    const gone = await get(`/${hash}`);
    assert.equal(gone.status, 410);
    assert.equal(gone.headers.get('x-reason'), 'hbsp:blob-deleted');
    assert.equal(t.purgeCalls.length, purgeBefore + 1);
    assert.deepEqual(t.purgeCalls.at(-1), [`https://cdn.test/${hash}`]); // octet-stream → extensionless
  });

  it('non-owner delete → 403 hbsp:forbidden', async () => {
    const data = uniq('owner-only', PLAIN_BYTES);
    const hash = sha256Hex(data);
    await upload(t.app, fx, 'alice', data, { hashClaim: hash });
    const res = await delBlob('bob', hash);
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('x-reason'), 'hbsp:forbidden');
  });

  it('DELETE status map (REV 2.1): missing → 404, already-deleted → 410', async () => {
    const missing = await delBlob('alice', 'be'.repeat(32));
    assert.equal(missing.status, 404);
    const data = uniq('delmap', PLAIN_BYTES);
    const hash = sha256Hex(data);
    await upload(t.app, fx, 'alice', data, { hashClaim: hash });
    await delBlob('alice', hash); // first delete → tombstone
    // second delete needs a FRESH signature (single-use guard burns the old one)
    const expiry = expIn(900);
    const again = await t.app.request(`/${hash}`, {
      method: 'DELETE',
      headers: { authorization: authHeader('alice', expiry, signMsg(fx, 'delete', hash, expiry, 'alice')) },
    });
    assert.equal(again.status, 410);
    assert.equal(again.headers.get('x-reason'), 'hbsp:blob-deleted');
  });

  it('re-upload of a deleted (non-blacklisted) blob reactivates → 201', async () => {
    const data = uniq('reactivate', PLAIN_BYTES);
    const hash = sha256Hex(data);
    await upload(t.app, fx, 'alice', data, { hashClaim: hash });
    await delBlob('alice', hash);
    const again = await upload(t.app, fx, 'bob', data, { hashClaim: hash });
    assert.equal(again.status, 201);
    assert.equal((await get(`/${hash}`)).status, 200);
  });
});

describe('AC#7 — MIME sniffing beats client headers; unknown → octet-stream + attachment', () => {
  it('unknown bytes → application/octet-stream, attachment, extensionless descriptor', async () => {
    const res = await upload(t.app, fx, 'alice', uniq('octet', PLAIN_BYTES));
    assert.equal(res.status, 201);
    const d = (await res.json()) as BlobDescriptor;
    assert.equal(d.type, 'application/octet-stream');
    assert.ok(!/\.[a-z0-9]+$/i.test(new URL(d.url).pathname), 'extensionless URL for octet-stream');
    const g = await get(d.url.replace('https://cdn.test', ''));
    assert.equal(g.headers.get('content-type'), 'application/octet-stream');
    assert.equal(g.headers.get('content-disposition'), 'attachment');
  });
  it('disallowed extension on GET → 404 (F-06 canonical-extension policy)', async () => {
    const res = await get(`/${canonical.hash}.html`);
    assert.equal(res.status, 404);
    const res2 = await get(`/${canonical.hash}.png`);
    assert.equal(res2.status, 200);
  });
});

describe('AC#9 + AC#13 — discovery document + purge contract', () => {
  it('/.well-known/hbsp.json advertises caps without media', async () => {
    const res = await t.app.request('/.well-known/hbsp.json');
    const j = (await res.json()) as any;
    assert.equal(j.ok, true);
    assert.deepEqual(j.caps, ['upload', 'delete', 'list']);
  });
  it('last-owner delete purged the canonical URL set (F-06/E-01)', async () => {
    const data = uniq('purge', PNG_BYTES);
    const res = await upload(t.app, fx, 'alice', data);
    assert.equal(res.status, 201);
    const d = (await res.json()) as BlobDescriptor;
    const purgeBefore = t.purgeCalls.length;
    const del = await delBlob('alice', d.sha256);
    assert.equal(del.status, 200);
    assert.equal(t.purgeCalls.length, purgeBefore + 1);
    const expected = [d.url.replace(/\.[a-z0-9]+$/, ''), d.url].filter((v, i, a) => a.indexOf(v) === i);
    assert.deepEqual(t.purgeCalls.at(-1), expected);
  });
});

describe('AC#10 — streamed byte-cap (chunked cannot bypass)', () => {
  it('body over maxBytes → 413 even without Content-Length', async () => {
    const small = makeTestApp(fx, { maxBytes: 500 });
    const data = Buffer.alloc(1000, 0x41);
    const hash = sha256Hex(data);
    const expiry = expIn(600);
    const sig = signMsg(fx, 'upload', hash, expiry, 'alice');
    const res = await small.app.request('/upload', {
      method: 'PUT',
      headers: { authorization: authHeader('alice', expiry, sig), 'x-sha-256': hash },
      body: new Uint8Array(data),
    });
    assert.equal(res.status, 413);
    assert.equal(res.headers.get('x-reason'), 'hbsp:payload-too-large');
  });
});

describe('AC#12 — SQLite durable; KV wipe loses no metadata', () => {
  it('fresh app instance on the same db file: blob + ownership intact', async () => {
    const dir = t.dir;
    const data = uniq('durable', PLAIN_BYTES);
    const hash = sha256Hex(data);
    await upload(t.app, fx, 'alice', data, { hashClaim: hash });

    const kv2 = new MemoryKV(); // "redis wiped"
    const store2 = new LocalFsStore(join(dir, 'store'));
    const db2 = new Db(join(dir, 'hbsp.db'));
    const app2 = createApp({
      kv: kv2,
      store: store2,
      db: db2,
      resolver: fixtureResolver(fx),
      blacklist: t.blacklist,
      purge: async () => {},
      config: t.config,
    });
    const res = await app2.request(`/${hash}`, { method: 'GET' });
    assert.equal(res.status, 200);
    const delRes = await app2.request(`/${hash}`, {
      method: 'DELETE',
      headers: { authorization: authHeader('alice', expIn(600), signMsg(fx, 'delete', hash, expIn(600), 'alice')) },
    });
    assert.equal(delRes.status, 200);
  });
});

describe('AC#14 — list endpoint (§4.3): auth-only, cross-account 403', () => {
  it('own list returns descriptors; other account → 403 hbsp:forbidden', async () => {
    const res = await listOwn('alice');
    assert.equal(res.status, 200);
    const arr = (await res.json()) as BlobDescriptor[];
    assert.ok(Array.isArray(arr));
    for (const d of arr) assert.equal(d.user, 'alice');

    const expiry = expIn(60);
    const sig = signMsg(fx, 'list', '-', expiry, 'bob');
    const cross = await t.app.request('/list/alice', {
      method: 'GET',
      headers: { authorization: authHeader('bob', expiry, sig) },
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.headers.get('x-reason'), 'hbsp:forbidden');
  });
});

describe('Stage B audit gaps (G-01..G-11)', () => {
  it('G-01: multisig posting authority enforces weight >= weight_threshold (F-12)', async () => {
    const ms = makeTestApp(fx, {
      resolver: async (account) => {
        if (account !== 'alice') throw Errors.authInvalid('unknown');
        return {
          posting: { key_auths: [[fx.alice.pub, 1], [fx.bob.pub, 2]], weight_threshold: 2 },
          reputation: '0',
        };
      },
    });
    const data = uniq('multisig', PLAIN_BYTES);
    const hash = sha256Hex(data);
    const exp1 = expIn(600);
    const sub = await ms.app.request('/upload', {
      method: 'PUT',
      headers: {
        authorization: authHeader('alice', exp1, signMsg(fx, 'upload', hash, exp1, 'alice')),
        'x-sha-256': hash,
      },
      body: new Uint8Array(data),
    });
    assert.equal(sub.status, 401);
    assert.equal(sub.headers.get('x-reason'), 'hbsp:auth-invalid');

    const exp2 = expIn(601);
    const sigBobForAlice = fx.bob.priv
      .sign(
        (await import('node:crypto'))
          .createHash('sha256')
          .update(`hbsp:v1:upload:${hash}:${exp2}:alice`, 'utf8')
          .digest(),
      )
      .toString();
    const ok = await ms.app.request('/upload', {
      method: 'PUT',
      headers: {
        authorization: authHeader('alice', exp2, sigBobForAlice),
        'x-sha-256': hash,
      },
      body: new Uint8Array(data),
    });
    assert.equal(ok.status, 201);
  });

  it('G-02: quarantined blob blocked on GET (451/404), PUT (403), and DELETE (403 evidence hold)', async () => {
    const data = uniq('quarantine', PLAIN_BYTES);
    const hash = sha256Hex(data);
    assert.equal((await upload(t.app, fx, 'alice', data)).status, 201);
    t.db.setStatus(hash, 'quarantined', now());

    const g451 = await get(`/${hash}`);
    assert.equal(g451.status, 451);
    assert.equal(g451.headers.get('x-reason'), 'hbsp:blob-unavailable-legal');
    assert.equal(g451.headers.get('cache-control'), 'no-store');

    const putQ = await upload(t.app, fx, 'bob', data);
    assert.equal(putQ.status, 403);
    assert.equal(putQ.headers.get('x-reason'), 'hbsp:blob-blacklisted');

    const delQ = await delBlob('alice', hash);
    assert.equal(delQ.status, 403);
    assert.equal(delQ.headers.get('x-reason'), 'hbsp:forbidden');

    const app404 = createApp({
      kv: t.kv,
      store: t.store,
      db: t.db,
      resolver: fixtureResolver(fx),
      blacklist: t.blacklist,
      purge: async () => {},
      config: { ...t.config, legalServeStatus: 404 },
    });
    const g404 = await app404.request(`/${hash}`, { method: 'GET' });
    assert.equal(g404.status, 404);
    assert.equal(g404.headers.get('x-reason'), 'hbsp:blob-not-found');
  });

  it('G-03: blacklisted account ingest rejected with 403 hbsp:account-blacklisted', async () => {
    const ba = makeTestApp(fx);
    ba.blacklist.accounts.add('bob');
    const res = await upload(ba.app, fx, 'bob', uniq('acct-ban', PLAIN_BYTES));
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('x-reason'), 'hbsp:account-blacklisted');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  it('G-05: fail-closed 503 hbsp:upstream-unavailable when Hive RPC resolver fails', async () => {
    const down = makeTestApp(fx, {
      resolver: async () => {
        throw Errors.upstream('hive rpc unavailable');
      },
    });
    const res = await upload(down.app, fx, 'alice', uniq('rpc-down', PLAIN_BYTES));
    assert.equal(res.status, 503);
    assert.equal(res.headers.get('x-reason'), 'hbsp:upstream-unavailable');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  it('G-06: expired, over-TTL, wrong-key, and mismatched X-SHA-256 tokens return pinned 401s', async () => {
    const data = uniq('auth-edge', PLAIN_BYTES);
    const hash = sha256Hex(data);

    const past = now() - 10;
    const rExp = await t.app.request('/upload', {
      method: 'PUT',
      headers: { authorization: authHeader('alice', past, signMsg(fx, 'upload', hash, past, 'alice')), 'x-sha-256': hash },
      body: new Uint8Array(data),
    });
    assert.equal(rExp.status, 401);
    assert.equal(rExp.headers.get('x-reason'), 'hbsp:auth-expired');

    const tooFar = expIn(90000);
    const rFar = await t.app.request('/upload', {
      method: 'PUT',
      headers: { authorization: authHeader('alice', tooFar, signMsg(fx, 'upload', hash, tooFar, 'alice')), 'x-sha-256': hash },
      body: new Uint8Array(data),
    });
    assert.equal(rFar.status, 401);
    assert.equal(rFar.headers.get('x-reason'), 'hbsp:auth-invalid');

    const exp = expIn(600);
    const rWrongKey = await t.app.request('/upload', {
      method: 'PUT',
      headers: { authorization: authHeader('alice', exp, signMsg(fx, 'upload', hash, exp, 'bob')), 'x-sha-256': hash },
      body: new Uint8Array(data),
    });
    assert.equal(rWrongKey.status, 401);
    assert.equal(rWrongKey.headers.get('x-reason'), 'hbsp:auth-invalid');

    const otherHash = sha256Hex(Buffer.from('different-claim'));
    const rInconsistent = await t.app.request('/upload', {
      method: 'PUT',
      headers: { authorization: authHeader('alice', exp, signMsg(fx, 'upload', hash, exp, 'alice')), 'x-sha-256': otherHash },
      body: new Uint8Array(data),
    });
    assert.equal(rInconsistent.status, 401);
    assert.equal(rInconsistent.headers.get('x-reason'), 'hbsp:auth-invalid');
  });

  it('G-07: burst rate limiter triggers 429 hbsp:quota-exceeded + Retry-After', async () => {
    const b = makeTestApp(fx, { quotaWeekly: 700, burstPerMin: 2 });
    assert.equal((await upload(b.app, fx, 'alice', uniq('b1', PLAIN_BYTES))).status, 201);
    assert.equal((await upload(b.app, fx, 'alice', uniq('b2', PLAIN_BYTES))).status, 201);
    const r3 = await upload(b.app, fx, 'alice', uniq('b3', PLAIN_BYTES));
    assert.equal(r3.status, 429);
    assert.equal(r3.headers.get('x-reason'), 'hbsp:quota-exceeded');
    assert.ok(r3.headers.get('retry-after'));
  });

  it('G-08: true ReadableStream without Content-Length aborts at maxBytes + cleans tmp file; CL early 413', async () => {
    const small = makeTestApp(fx, { maxBytes: 500 });
    const c1 = Buffer.alloc(300, 0x41);
    const c2 = Buffer.alloc(300, 0x42);
    const full = Buffer.concat([c1, c2]);
    const hash = sha256Hex(full);
    const exp = expIn(600);
    const rs = new ReadableStream<Uint8Array>({
      start(ctrl) {
        ctrl.enqueue(new Uint8Array(c1));
        ctrl.enqueue(new Uint8Array(c2));
        ctrl.close();
      },
    });
    const res = await small.app.request('/upload', {
      method: 'PUT',
      headers: { authorization: authHeader('alice', exp, signMsg(fx, 'upload', hash, exp, 'alice')), 'x-sha-256': hash },
      body: rs,
      // @ts-expect-error node fetch requires duplex for stream bodies
      duplex: 'half',
    });
    assert.equal(res.status, 413);
    assert.equal(res.headers.get('x-reason'), 'hbsp:payload-too-large');
    assert.equal(readdirSync(join(small.dir, 'store', 'tmp')).length, 0);

    const exp2 = expIn(601);
    const early = await small.app.request('/upload', {
      method: 'PUT',
      headers: {
        authorization: authHeader('alice', exp2, signMsg(fx, 'upload', hash, exp2, 'alice')),
        'x-sha-256': hash,
        'content-length': '999999',
      },
      body: new Uint8Array(Buffer.from('tiny')),
    });
    assert.equal(early.status, 413);
    assert.equal(early.headers.get('x-reason'), 'hbsp:payload-too-large');
  });

  it('G-09: non-Hive scheme → auth-invalid; unauth → hive-auth-required; OPTIONS /list; 405 + Allow; 416 X-Reason; .jpeg; HEAD zero-egress', async () => {
    const basicRes = await t.app.request('/upload', {
      method: 'PUT',
      headers: { authorization: 'Basic dGVzdA==' },
      body: new Uint8Array(PLAIN_BYTES),
    });
    assert.equal(basicRes.status, 401);
    assert.equal(basicRes.headers.get('x-reason'), 'hbsp:auth-invalid');

    const unauthNoBind = await t.app.request('/upload', { method: 'PUT', body: new Uint8Array(PLAIN_BYTES) });
    assert.equal(unauthNoBind.status, 401);
    assert.equal(unauthNoBind.headers.get('x-reason'), 'hbsp:hive-auth-required');

    const optList = await t.app.request('/list/alice', { method: 'OPTIONS' });
    assert.equal(optList.status, 204);
    assert.equal(optList.headers.get('allow'), 'GET, OPTIONS');

    const mUpload = await t.app.request('/upload', { method: 'POST' });
    assert.equal(mUpload.status, 405);
    assert.equal(mUpload.headers.get('allow'), 'PUT, HEAD, OPTIONS');
    assert.equal(mUpload.headers.get('x-reason'), 'hbsp:method-not-allowed');
    assert.equal(mUpload.headers.get('cache-control'), 'no-store');

    const mBlob = await t.app.request(`/${canonical.hash}`, { method: 'PUT' });
    assert.equal(mBlob.status, 405);
    assert.equal(mBlob.headers.get('allow'), 'GET, HEAD, DELETE, OPTIONS');

    const r416 = await get(`/${canonical.hash}`, `bytes=${canonical.desc.size + 10}-`);
    assert.equal(r416.status, 416);
    assert.equal(r416.headers.get('x-reason'), 'hbsp:range-not-satisfiable');
    assert.equal(r416.headers.get('cache-control'), 'no-store');

    const rBigSuffix = await get(`/${canonical.hash}`, 'bytes=-99999');
    assert.equal(rBigSuffix.status, 206);
    assert.equal((await rBigSuffix.arrayBuffer()).byteLength, canonical.desc.size);

    const jpgData = uniq('jpg-alias', JPEG_BYTES);
    const jpgUp = await upload(t.app, fx, 'alice', jpgData);
    assert.equal(jpgUp.status, 201);
    const jpgHash = sha256Hex(jpgData);
    assert.equal((await get(`/${jpgHash}.jpeg`)).status, 200);
    assert.equal((await get(`/${jpgHash}.jpg`)).status, 200);

    // HEAD uses SQLite metadata only — zero storage egress (REV 2.1)
    let storeGets = 0;
    const origGet = t.store.get.bind(t.store);
    t.store.get = async (...args) => {
      storeGets++;
      return origGet(...args);
    };
    try {
      const h = await head(`/${jpgHash}.jpeg`);
      assert.equal(h.status, 200);
      assert.equal(storeGets, 0);
    } finally {
      t.store.get = origGet;
    }
  });

  it('G-10: /list pagination (limit/offset) + excludes deleted; DELETE replay → 401 hbsp:auth-replayed', async () => {
    const p = makeTestApp(fx);
    const d1 = uniq('p1', PLAIN_BYTES);
    const d2 = uniq('p2', PLAIN_BYTES);
    const d3 = uniq('p3', PLAIN_BYTES);
    assert.equal((await upload(p.app, fx, 'alice', d1)).status, 201);
    await new Promise((r) => setTimeout(r, 1050)); // uploaded_at has 1s Unix resolution
    assert.equal((await upload(p.app, fx, 'alice', d2)).status, 201);
    await new Promise((r) => setTimeout(r, 1050));
    assert.equal((await upload(p.app, fx, 'alice', d3)).status, 201);

    // Replay-protected DELETE check
    const delExp = expIn(600);
    const delHash = sha256Hex(d2);
    const delAuth = authHeader('alice', delExp, signMsg(fx, 'delete', delHash, delExp, 'alice'));
    const del1 = await p.app.request(`/${delHash}`, { method: 'DELETE', headers: { authorization: delAuth } });
    assert.equal(del1.status, 200);
    const del2 = await p.app.request(`/${delHash}`, { method: 'DELETE', headers: { authorization: delAuth } });
    assert.equal(del2.status, 401);
    assert.equal(del2.headers.get('x-reason'), 'hbsp:auth-replayed');

    const listExp = expIn(60);
    const listHdr = { authorization: authHeader('alice', listExp, signMsg(fx, 'list', '-', listExp, 'alice')) };
    const page = await p.app.request('/list/alice?limit=1&offset=1', { method: 'GET', headers: listHdr });
    assert.equal(page.status, 200);
    const items = (await page.json()) as BlobDescriptor[];
    assert.equal(items.length, 1);
    assert.equal(items[0].sha256, sha256Hex(d1)); // d3 is offset=0, d2 deleted, d1 is offset=1
  });

  it('G-11: concurrent first-uploads of same new blob resolve cleanly (201 + 200, zero 503)', async () => {
    const data = uniq('race', PNG_BYTES);
    const hash = sha256Hex(data);
    const e1 = expIn(600);
    const e2 = expIn(601);
    const [r1, r2] = await Promise.all([
      t.app.request('/upload', {
        method: 'PUT',
        headers: { authorization: authHeader('alice', e1, signMsg(fx, 'upload', hash, e1, 'alice')), 'x-sha-256': hash },
        body: new Uint8Array(data),
      }),
      t.app.request('/upload', {
        method: 'PUT',
        headers: { authorization: authHeader('bob', e2, signMsg(fx, 'upload', hash, e2, 'bob')), 'x-sha-256': hash },
        body: new Uint8Array(data),
      }),
    ]);
    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [200, 201]);
    assert.equal(t.db.countOwners(hash), 2);
  });
});

describe('Landing UI & discovery stats/info', () => {
  it('GET / serves strict-CSP HTML when Accept includes text/html, and JSON otherwise', async () => {
    const htmlRes = await t.app.request('/', { headers: { accept: 'text/html,application/xhtml+xml' } });
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('content-type') ?? '', /^text\/html/);
    const csp = htmlRes.headers.get('content-security-policy') ?? '';
    assert.match(csp, /script-src 'self'/);
    assert.equal(csp.includes('unsafe-inline'), false);
    const html = await htmlRes.text();
    assert.match(html, /\/_ui\/style\.css/);
    assert.match(html, /\/_ui\/app\.js/);
    assert.equal(/<script\b(?![^>]*\bsrc=)/i.test(html), false);

    for (const hdrs of [{ accept: 'application/json' }, {} as Record<string, string>]) {
      const jsonRes = await t.app.request('/', { headers: hdrs });
      assert.equal(jsonRes.status, 200);
      assert.match(jsonRes.headers.get('content-type') ?? '', /^application\/json/);
      const j = (await jsonRes.json()) as any;
      assert.equal(j.ok, true);
      assert.ok(j.stats.totalBlobs >= 1);
      assert.ok(j.stats.totalBytes > 0);
      assert.ok(j.stats.uploads24h >= 1);
      assert.equal(j.info.maxBytes, t.config.maxBytes);
    }
  });

  it('GET /.well-known/hbsp.json always returns JSON even with Accept: text/html', async () => {
    const res = await t.app.request('/.well-known/hbsp.json', { headers: { accept: 'text/html' } });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /^application\/json/);
    const j = (await res.json()) as any;
    assert.deepEqual(j.caps, ['upload', 'delete', 'list']);
    assert.ok(typeof j.stats?.totalBlobs === 'number');
  });

  it('GET /_ui/app.js and /_ui/style.css return static assets; POST returns 405', async () => {
    const js = await t.app.request('/_ui/app.js');
    assert.equal(js.status, 200);
    assert.match(js.headers.get('content-type') ?? '', /^application\/javascript/);
    assert.equal(js.headers.get('x-content-type-options'), 'nosniff');

    const css = await t.app.request('/_ui/style.css');
    assert.equal(css.status, 200);
    assert.match(css.headers.get('content-type') ?? '', /^text\/css/);
    assert.equal(css.headers.get('x-content-type-options'), 'nosniff');

    const bad = await t.app.request('/_ui/app.js', { method: 'POST' });
    assert.equal(bad.status, 405);
    assert.equal(bad.headers.get('allow'), 'GET, OPTIONS');
  });
});

describe('ALLOWED_ACCOUNTS allowlist', () => {
  it('permits allowlisted account, blocks others with 403, keeps public reads open, hides allowlist names', async () => {
    const wl = makeTestApp(fx, { allowedAccounts: ['alice'] });
    const dataA = uniq('wl-alice', PNG_BYTES);
    const upA = await upload(wl.app, fx, 'alice', dataA);
    assert.equal(upA.status, 201);
    const hashA = sha256Hex(dataA);

    const listExpA = expIn(60);
    const listA = await wl.app.request('/list/alice', {
      method: 'GET',
      headers: { authorization: authHeader('alice', listExpA, signMsg(fx, 'list', '-', listExpA, 'alice')) },
    });
    assert.equal(listA.status, 200);

    const dataB = uniq('wl-bob', PNG_BYTES);
    const upB = await upload(wl.app, fx, 'bob', dataB);
    assert.equal(upB.status, 403);
    assert.equal(upB.headers.get('x-reason'), 'hbsp:forbidden');
    assert.equal(upB.headers.get('cache-control'), 'no-store');
    assert.equal(wl.db.getBlob(sha256Hex(dataB)), undefined);
    assert.equal(await wl.kv.zcard('hbsp:quota:bob'), 0);

    const listExpB = expIn(60);
    const listB = await wl.app.request('/list/bob', {
      method: 'GET',
      headers: { authorization: authHeader('bob', listExpB, signMsg(fx, 'list', '-', listExpB, 'bob')) },
    });
    assert.equal(listB.status, 403);
    assert.equal(listB.headers.get('x-reason'), 'hbsp:forbidden');

    // Public read stays open
    const readA = await wl.app.request(`/${hashA}`, { method: 'GET' });
    assert.equal(readA.status, 200);

    // Discovery shows restricted flag without leaking allowlisted account names
    const disc = await wl.app.request('/.well-known/hbsp.json');
    assert.equal(disc.status, 200);
    const raw = await disc.text();
    const j = JSON.parse(raw);
    assert.equal(j.info.restricted, true);
    assert.equal(j.info.authMethod, 'Hive Posting Key (Allowlist)');
    assert.equal(raw.includes('alice'), false);
  });
});

describe('E-05 — strong ETag + 304 Not Modified', () => {
  it('GET and HEAD emit ETag; matching If-None-Match returns 304 with zero storage egress; blocked/deleted never return 304', async () => {
    const data = uniq('etag', PNG_BYTES);
    const up = await upload(t.app, fx, 'alice', data);
    assert.equal(up.status, 201);
    const hash = sha256Hex(data);
    const expectedTag = `"${hash}"`;

    const g = await get(`/${hash}`);
    assert.equal(g.status, 200);
    assert.equal(g.headers.get('etag'), expectedTag);

    const h = await head(`/${hash}`);
    assert.equal(h.status, 200);
    assert.equal(h.headers.get('etag'), expectedTag);

    let storeGets = 0;
    const origGet = t.store.get.bind(t.store);
    t.store.get = async (...args) => {
      storeGets++;
      return origGet(...args);
    };
    try {
      for (const inm of [expectedTag, `W/${expectedTag}`, `"other", ${expectedTag}`, '*']) {
        const r304 = await t.app.request(`/${hash}`, { headers: { 'if-none-match': inm } });
        assert.equal(r304.status, 304);
        assert.equal(r304.headers.get('etag'), expectedTag);
      }
      assert.equal(storeGets, 0);

      const miss = await t.app.request(`/${hash}`, { headers: { 'if-none-match': '"deadbeef"' } });
      assert.equal(miss.status, 200);
      assert.equal(storeGets, 1);
    } finally {
      t.store.get = origGet;
    }

    // Blacklisted & deleted blobs MUST still return 451 / 410 even with matching If-None-Match
    t.blacklist.hashes.add(hash);
    const blocked = await t.app.request(`/${hash}`, { headers: { 'if-none-match': expectedTag } });
    assert.equal(blocked.status, 451);
    t.blacklist.hashes.delete(hash);

    assert.equal((await delBlob('alice', hash)).status, 200);
    const gone = await t.app.request(`/${hash}`, { headers: { 'if-none-match': expectedTag } });
    assert.equal(gone.status, 410);
  });
});

describe('E-03 — HEAD /upload preflight', () => {
  it('returns 200 without burning single-use token so immediate PUT succeeds, then second PUT replays 401', async () => {
    const data = uniq('preflight', PNG_BYTES);
    const hash = sha256Hex(data);
    const expiry = expIn(600);
    const hdrs = {
      authorization: authHeader('alice', expiry, signMsg(fx, 'upload', hash, expiry, 'alice')),
      'x-sha-256': hash,
      'x-content-length': String(data.length),
      'x-content-type': 'image/png',
    };

    const pre = await t.app.request('/upload', { method: 'HEAD', headers: hdrs });
    assert.equal(pre.status, 200);
    assert.equal(pre.headers.get('cache-control'), 'no-store');

    const put1 = await t.app.request('/upload', { method: 'PUT', headers: hdrs, body: new Uint8Array(data) });
    assert.equal(put1.status, 201);

    const put2 = await t.app.request('/upload', { method: 'PUT', headers: hdrs, body: new Uint8Array(data) });
    assert.equal(put2.status, 401);
    assert.equal(put2.headers.get('x-reason'), 'hbsp:auth-replayed');

    const getUpload = await t.app.request('/upload', { method: 'GET' });
    assert.equal(getUpload.status, 405);
    assert.equal(getUpload.headers.get('allow'), 'PUT, HEAD, OPTIONS');
  });

  it('rejects oversize X-Content-Length (413), low-rep/allowlist (403), and over-quota (429)', async () => {
    const small = makeTestApp(fx, { maxBytes: 500, quotaWeekly: 1, allowedAccounts: ['alice', 'lowrep'] });
    const data = uniq('pf-checks', PLAIN_BYTES);
    const hash = sha256Hex(data);

    const e1 = expIn(600);
    const r413 = await small.app.request('/upload', {
      method: 'HEAD',
      headers: {
        authorization: authHeader('alice', e1, signMsg(fx, 'upload', hash, e1, 'alice')),
        'x-sha-256': hash,
        'x-content-length': '501',
      },
    });
    assert.equal(r413.status, 413);
    assert.equal(r413.headers.get('x-reason'), 'hbsp:payload-too-large');

    const e2 = expIn(601);
    const rLow = await small.app.request('/upload', {
      method: 'HEAD',
      headers: {
        authorization: authHeader('lowrep', e2, signMsg(fx, 'upload', hash, e2, 'lowrep')),
        'x-sha-256': hash,
      },
    });
    assert.equal(rLow.status, 403);
    assert.equal(rLow.headers.get('x-reason'), 'hbsp:reputation-too-low');

    const e3 = expIn(602);
    const rAllow = await small.app.request('/upload', {
      method: 'HEAD',
      headers: {
        authorization: authHeader('bob', e3, signMsg(fx, 'upload', hash, e3, 'bob')),
        'x-sha-256': hash,
      },
    });
    assert.equal(rAllow.status, 403);
    assert.equal(rAllow.headers.get('x-reason'), 'hbsp:forbidden');

    assert.equal((await upload(small.app, fx, 'alice', data)).status, 201);
    const e4 = expIn(603);
    const rQuota = await small.app.request('/upload', {
      method: 'HEAD',
      headers: {
        authorization: authHeader('alice', e4, signMsg(fx, 'upload', hash, e4, 'alice')),
        'x-sha-256': hash,
      },
    });
    assert.equal(rQuota.status, 429);
    assert.equal(rQuota.headers.get('x-reason'), 'hbsp:quota-exceeded');
  });
});

describe('AUD-03 — allowlist and signature recovery run before Hive RPC', () => {
  it('non-allowlisted account and unrecoverable signature fail with zero outbound RPC calls', async () => {
    let rpcCalls = 0;
    const guarded = makeTestApp(fx, {
      allowedAccounts: ['alice'],
      resolver: async (acct) => {
        rpcCalls++;
        return fixtureResolver(fx)(acct);
      },
    });
    const hash = sha256Hex(PLAIN_BYTES);
    const exp = expIn(600);

    // 1. Disallowed account blocked with 403 before RPC
    const rDisallowed = await guarded.app.request('/upload', {
      method: 'PUT',
      headers: {
        authorization: authHeader('bob', exp, signMsg(fx, 'upload', hash, exp, 'bob')),
        'x-sha-256': hash,
      },
      body: new Uint8Array(PLAIN_BYTES),
    });
    assert.equal(rDisallowed.status, 403);
    assert.equal(rDisallowed.headers.get('x-reason'), 'hbsp:forbidden');
    assert.equal(rpcCalls, 0);

    // 2. Unrecoverable garbage signature on allowlisted account blocked with 401 before RPC
    const rGarbageSig = await guarded.app.request('/upload', {
      method: 'PUT',
      headers: {
        authorization: authHeader('alice', exp, '0'.repeat(130)),
        'x-sha-256': hash,
      },
      body: new Uint8Array(PLAIN_BYTES),
    });
    assert.equal(rGarbageSig.status, 401);
    assert.equal(rGarbageSig.headers.get('x-reason'), 'hbsp:auth-invalid');
    assert.equal(rpcCalls, 0);
  });
});
