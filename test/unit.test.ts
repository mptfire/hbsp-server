import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hiveReputation } from '../src/policy/reputation.js';
import { parseAuthorization } from '../src/auth/header.js';
import { canonicalMessage } from '../src/auth/message.js';
import { hashEntryToHex, base58Encode, sha256Hex } from '../src/util/hex.js';
import { Errors } from '../src/util/errors.js';
import { parseRange } from '../src/routes/blobHeaders.js';
import { MemoryKV } from '../src/kv/index.js';
import { Blacklist } from '../src/policy/blacklist.js';
import { APP_JS, INDEX_HTML } from '../src/ui/assets.js';
import { loadConfig } from '../src/config.js';

function throwsReason(fn: () => void, reason: string): void {
  try {
    fn();
    assert.fail(`expected ${reason}`);
  } catch (e: any) {
    assert.equal(e.reason, reason);
  }
}

describe('unit — Hive reputation formula (REV 2.1, centered at 25)', () => {
  it('raw 0 → 25 (new-account trap, F-09)', () => {
    assert.equal(hiveReputation('0'), 25);
    assert.equal(hiveReputation(0), 25);
  });
  it('raw -10^10 → 16 (passes a rep≥10 gate)', () => {
    assert.equal(hiveReputation('-10000000000'), 16);
  });
  it('raw -10^11 → 7 (fails a rep≥10 gate)', () => {
    assert.equal(hiveReputation('-100000000000'), 7);
  });
  it('raw 10^10 → 34; raw 10^13 → 61', () => {
    assert.equal(hiveReputation('10000000000'), 34);
    assert.equal(hiveReputation('10000000000000'), 61);
  });
});

describe('unit — Authorization header grammar (F-08)', () => {
  const ok = 'Hive username=alice expiry=1796040000 sig=' + 'a'.repeat(130);
  it('accepts a well-formed header', () => {
    const a = parseAuthorization(ok);
    assert.equal(a.username, 'alice');
    assert.equal(a.expiry, 1796040000);
  });
  it('missing header → hbsp:hive-auth-required', () => {
    throwsReason(() => parseAuthorization(undefined), 'hbsp:hive-auth-required');
  });
  it('wrong scheme → hbsp:auth-invalid', () => {
    throwsReason(() => parseAuthorization('Bearer xyz'), 'hbsp:auth-invalid');
  });
  it('duplicate parameter → hbsp:auth-invalid', () => {
    throwsReason(() => parseAuthorization('Hive username=a username=b expiry=1 sig=' + 'a'.repeat(130)), 'hbsp:auth-invalid');
  });
  it('non-canonical expiry (leading zero) → hbsp:auth-invalid', () => {
    throwsReason(() => parseAuthorization('Hive username=alice expiry=0123 sig=' + 'a'.repeat(130)), 'hbsp:auth-invalid');
  });
  it('bad sig grammar (129 hex) → hbsp:auth-invalid', () => {
    throwsReason(() => parseAuthorization('Hive username=alice expiry=123 sig=' + 'a'.repeat(129)), 'hbsp:auth-invalid');
  });
  it('uppercase username → hbsp:auth-invalid', () => {
    throwsReason(() => parseAuthorization('Hive username=Alice expiry=123 sig=' + 'a'.repeat(130)), 'hbsp:auth-invalid');
  });
  it('non-Hive scheme → hbsp:auth-invalid', () => {
    throwsReason(() => parseAuthorization('Basic dGVzdA=='), 'hbsp:auth-invalid');
  });
  it('invalid Hive account segments (trailing hyphen / consecutive dots) → hbsp:auth-invalid', () => {
    throwsReason(() => parseAuthorization('Hive username=alice- expiry=123 sig=' + 'a'.repeat(130)), 'hbsp:auth-invalid');
    throwsReason(() => parseAuthorization('Hive username=a..b expiry=123 sig=' + 'a'.repeat(130)), 'hbsp:auth-invalid');
  });
});

describe('unit — canonical message', () => {
  it('exact wire format', () => {
    assert.equal(
      canonicalMessage('upload', 'ab'.repeat(32), 1796040000, 'alice'),
      `hbsp:v1:upload:${'ab'.repeat(32)}:1796040000:alice`,
    );
    assert.equal(canonicalMessage('list', '-', 123, 'bob'), 'hbsp:v1:list:-:123:bob');
  });
});

describe('unit — blacklist hash entries (F-11)', () => {
  it('passes hex through', () => {
    const h = sha256Hex('x');
    assert.equal(hashEntryToHex(h), h);
  });
  it('decodes Ecency D{base58(sha256)} entries', () => {
    const digest = Buffer.from(sha256Hex('ecency-style'), 'hex');
    const encoded = 'D' + base58Encode(digest);
    assert.equal(hashEntryToHex(encoded), digest.toString('hex'));
  });
  it('decodes 0x12-0x20 multihash entries', () => {
    const digest = Buffer.from(sha256Hex('multihash-style'), 'hex');
    const encoded = base58Encode(Buffer.concat([Buffer.from([0x12, 0x20]), digest]));
    assert.equal(hashEntryToHex(encoded), digest.toString('hex'));
  });
  it('rejects garbage', () => {
    assert.throws(() => hashEntryToHex('not-a-hash!!'));
  });
});

describe('unit — error reasons carry hbsp:* prefixes', () => {
  it('spot-check the pinned table', () => {
    assert.equal(Errors.authReplayed().reason, 'hbsp:auth-replayed');
    assert.equal(Errors.legal().reason, 'hbsp:blob-unavailable-legal');
    assert.equal(Errors.blobDeleted().reason, 'hbsp:blob-deleted');
    assert.equal(Errors.quota().reason, 'hbsp:quota-exceeded');
    assert.equal(Errors.methodNotAllowed().reason, 'hbsp:method-not-allowed');
    assert.equal(Errors.rangeNotSatisfiable().reason, 'hbsp:range-not-satisfiable');
  });
});

describe('unit — parseRange RFC 9110 suffix bounds', () => {
  it('suffix > size returns full representation; zero-byte blob is unsat', () => {
    assert.deepEqual(parseRange('bytes=-99999', 100), { start: 0, end: 99 });
    assert.equal(parseRange('bytes=-10', 0), 'unsat');
    assert.equal(parseRange('bytes=-0', 100), 'unsat');
  });
});

describe('unit — MemoryKV.incrEx preserves initial window TTL', () => {
  it('subsequent increments do not reset expiry', async () => {
    const kv = new MemoryKV();
    assert.equal(await kv.incrEx('k', 1), 1);
    await new Promise((r) => setTimeout(r, 650));
    assert.equal(await kv.incrEx('k', 1), 2);
    await new Promise((r) => setTimeout(r, 450));
    assert.equal(await kv.get('k'), null);
  });
});

describe('unit — Blacklist refresh resilience, isolation, un-blacklist, and localDir (G-04)', () => {
  it('isolates bad entries, keeps last-known-good on fetch error, supports removal, merges localDir', async () => {
    const good1 = sha256Hex('good-1');
    const good2 = sha256Hex('good-2');
    const localHash = sha256Hex('local-1');
    const localDir = mkdtempSync(join(tmpdir(), 'hbsp-bl-'));
    writeFileSync(join(localDir, 'override.json'), JSON.stringify({ accounts: ['badacct'], images: [localHash] }));

    let mode: 'ok' | 'fail' | 'removed' = 'ok';
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async () => {
      if (mode === 'fail') return new Response('boom', { status: 500 });
      if (mode === 'removed') {
        return new Response(JSON.stringify({ accounts: [], images: [good2] }), { status: 200 });
      }
      return new Response(
        JSON.stringify({ accounts: ['evil'], images: [good1, 'not-a-valid-hash!!', good2] }),
        { status: 200 },
      );
    }) as typeof fetch;

    try {
      const bl = new Blacklist(['https://bl.test/list.json'], localDir, { warn: () => {} });
      await bl.refresh();
      assert.equal(bl.isHashBlocked(good1), true);
      assert.equal(bl.isHashBlocked(good2), true); // bad entry in middle did NOT abort good2
      assert.equal(bl.isHashBlocked(localHash), true);
      assert.equal(bl.accounts.has('evil'), true);
      assert.equal(bl.accounts.has('badacct'), true);

      mode = 'fail';
      await bl.refresh();
      assert.equal(bl.isHashBlocked(good1), true); // last-known-good retained
      assert.equal(bl.accounts.has('evil'), true);

      mode = 'removed';
      await bl.refresh();
      assert.equal(bl.isHashBlocked(good1), false); // removed upstream
      assert.equal(bl.accounts.has('evil'), false);
      assert.equal(bl.isHashBlocked(good2), true);
      assert.equal(bl.isHashBlocked(localHash), true); // local override still enforced
      assert.equal(bl.accounts.has('badacct'), true);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe('unit — landing UI assets safety & syntax', () => {
  it('APP_JS parses cleanly with zero innerHTML and INDEX_HTML has no inline script', () => {
    assert.doesNotThrow(() => new Function(APP_JS));
    assert.equal(APP_JS.includes('innerHTML'), false);
    assert.equal(/<script\b(?![^>]*\bsrc=)/i.test(INDEX_HTML), false);
  });
});

describe('unit — ALLOWED_ACCOUNTS config parsing', () => {
  it('parses trimmed lowercase set when configured, null when unset or empty', () => {
    assert.deepEqual(loadConfig({ ALLOWED_ACCOUNTS: ' alice , Bob ' }).allowedAccounts, new Set(['alice', 'bob']));
    assert.equal(loadConfig({}).allowedAccounts, null);
    assert.equal(loadConfig({ ALLOWED_ACCOUNTS: '  ,  ' }).allowedAccounts, null);
  });
});
