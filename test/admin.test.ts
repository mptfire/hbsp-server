import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import { makeFixtures, makeTestApp, upload, PNG_BYTES, PLAIN_BYTES, sha256Hex } from './helpers.js';
import { runAdmin } from '../src/cli/admin.js';
import { Blacklist } from '../src/policy/blacklist.js';

describe('E-04 — hbsp-admin local moderation CLI', () => {
  it('supports inspect, quarantine, takedown, refcount-safe ban-account, unban, and audit log', async () => {
    const fx = makeFixtures();
    const t = makeTestApp(fx);
    const blDir = join(t.dir, 'bl-local');
    const deps = {
      db: t.db,
      store: t.store,
      purge: async (urls: string[]) => {
        t.purgeCalls.push(urls);
      },
      publicBaseUrl: t.config.publicBaseUrl,
      blacklistLocalDir: blDir,
      now: () => 1765300000,
    };

    const soleData = Buffer.concat([PNG_BYTES, Buffer.from('-admin-sole')]);
    const soleHash = sha256Hex(soleData);
    assert.equal((await upload(t.app, fx, 'alice', soleData)).status, 201);

    const sharedData = Buffer.concat([PLAIN_BYTES, Buffer.from('-admin-shared')]);
    const sharedHash = sha256Hex(sharedData);
    assert.equal((await upload(t.app, fx, 'alice', sharedData)).status, 201);
    assert.equal((await upload(t.app, fx, 'bob', sharedData)).status, 200);

    // inspect blob & account
    const inspBlob = (await runAdmin(['inspect', soleHash], deps)) as any;
    assert.equal(inspBlob.kind, 'blob');
    assert.equal(inspBlob.owners.length, 1);
    assert.equal(inspBlob.owners[0].account, 'alice');

    const inspAcct = (await runAdmin(['inspect', 'alice'], deps)) as any;
    assert.equal(inspAcct.kind, 'account');
    assert.equal(inspAcct.blobCount, 2);

    // quarantine preserves bytes on disk, writes operator-override.json, purges URLs
    const purgesBefore = t.purgeCalls.length;
    const q = (await runAdmin(['quarantine', soleHash, '--reason', 'csam-hold'], deps)) as any;
    assert.equal(q.status, 'quarantined');
    assert.notEqual(await t.store.sizeOf(soleHash), null);
    assert.equal(t.purgeCalls.length, purgesBefore + 1);
    assert.deepEqual(t.purgeCalls.at(-1), [`https://cdn.test/${soleHash}`, `https://cdn.test/${soleHash}.png`]);

    const ov1 = JSON.parse(readFileSync(join(blDir, 'operator-override.json'), 'utf8'));
    assert.ok(ov1.images.includes(soleHash));

    // takedown deletes bytes from store, tombstones DB, keeps hash in override
    const tdData = Buffer.concat([PLAIN_BYTES, Buffer.from('-admin-td')]);
    const tdHash = sha256Hex(tdData);
    assert.equal((await upload(t.app, fx, 'bob', tdData)).status, 201);
    await runAdmin(['takedown', tdHash, '--reason', 'dmca-123'], deps);
    assert.equal(await t.store.sizeOf(tdHash), null);
    assert.equal(t.db.getBlob(tdHash)?.status, 'deleted');

    // ban-account --purge-blobs removes alice from sharedHash (bob keeps it live!) and leaves quarantined soleHash alone
    const ban = (await runAdmin(['ban-account', 'alice', '--purge-blobs', '--reason', 'repeat-infringer'], deps)) as any;
    assert.equal(ban.action, 'ban-account');
    assert.notEqual(await t.store.sizeOf(sharedHash), null);
    assert.equal(t.db.getBlob(sharedHash)?.status, 'active');
    assert.equal(t.db.countOwners(sharedHash), 1);

    // Blacklist.refresh loads operator-override.json cleanly
    const freshBl = new Blacklist([], blDir, { warn: () => {} });
    await freshBl.refresh();
    assert.equal(freshBl.accounts.has('alice'), true);
    assert.equal(freshBl.isHashBlocked(tdHash), true);

    // unban removes entry from override
    await runAdmin(['unban', 'alice', '--reason', 'appeal-accepted'], deps);
    await runAdmin(['unban', tdHash, '--reason', 'retracted'], deps);
    const freshBl2 = new Blacklist([], blDir, { warn: () => {} });
    await freshBl2.refresh();
    assert.equal(freshBl2.accounts.has('alice'), false);
    assert.equal(freshBl2.isHashBlocked(tdHash), false);

    // audit log recorded all actions
    const audit = (await runAdmin(['audit', '--limit', '10'], deps)) as any;
    assert.ok(audit.entries.length >= 5);
    assert.ok(audit.entries.some((e: any) => e.action === 'quarantine' && e.reason === 'csam-hold'));
  });
});
