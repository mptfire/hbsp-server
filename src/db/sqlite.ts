import Database from 'better-sqlite3';

/**
 * Durable metadata store (F-07, REV 2.1): blob descriptors, refcounted owner
 * sets, delete tombstones, quarantine/evidence-hold status, /list indexes.
 * SQLite WAL on a persistent volume; survives restarts by design.
 */

export type BlobStatus = 'active' | 'deleted' | 'quarantined';

export interface BlobRow {
  sha256: string;
  size: number;
  mime: string;
  ext: string | null;
  status: BlobStatus;
  created_at: number;
  updated_at: number;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS blobs (
  sha256     TEXT PRIMARY KEY,
  size       INTEGER NOT NULL,
  mime       TEXT NOT NULL,
  ext        TEXT,
  status     TEXT NOT NULL DEFAULT 'active',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owners (
  sha256      TEXT NOT NULL,
  account     TEXT NOT NULL,
  uploaded_at INTEGER NOT NULL,
  PRIMARY KEY (sha256, account)
);
CREATE INDEX IF NOT EXISTS idx_owners_acct ON owners(account, uploaded_at DESC);
CREATE TABLE IF NOT EXISTS audit_log (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts     INTEGER NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  reason TEXT NOT NULL
);
`;

export class Db {
  private db: Database.Database;

  constructor(file: string) {
    this.db = new Database(file);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('busy_timeout = 5000');
    this.db.exec(SCHEMA);
  }

  getBlob(hash: string): BlobRow | undefined {
    return this.db.prepare('SELECT * FROM blobs WHERE sha256 = ?').get(hash) as BlobRow | undefined;
  }

  insertBlob(b: { sha256: string; size: number; mime: string; ext: string | null; status: BlobStatus; now: number }): void {
    this.db
      .prepare('INSERT INTO blobs (sha256, size, mime, ext, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(b.sha256, b.size, b.mime, b.ext, b.status, b.now, b.now);
  }

  setStatus(hash: string, status: BlobStatus, now: number): void {
    this.db.prepare('UPDATE blobs SET status = ?, updated_at = ? WHERE sha256 = ?').run(status, now, hash);
  }

  /** INSERT OR IGNORE — returns true when the account was newly added to the owner set. */
  addOwner(hash: string, account: string, now: number): boolean {
    const r = this.db
      .prepare('INSERT OR IGNORE INTO owners (sha256, account, uploaded_at) VALUES (?, ?, ?)')
      .run(hash, account, now);
    return r.changes > 0;
  }

  removeOwner(hash: string, account: string): boolean {
    const r = this.db.prepare('DELETE FROM owners WHERE sha256 = ? AND account = ?').run(hash, account);
    return r.changes > 0;
  }

  countOwners(hash: string): number {
    const r = this.db.prepare('SELECT COUNT(*) AS c FROM owners WHERE sha256 = ?').get(hash) as { c: number };
    return r.c;
  }

  listForAccount(account: string, limit: number, offset: number): Array<BlobRow & { uploaded_at: number }> {
    return this.db
      .prepare(
        `SELECT b.*, o.uploaded_at FROM blobs b
         JOIN owners o ON o.sha256 = b.sha256
         WHERE o.account = ? AND b.status = 'active'
         ORDER BY o.uploaded_at DESC LIMIT ? OFFSET ?`,
      )
      .all(account, limit, offset) as Array<BlobRow & { uploaded_at: number }>;
  }

  /** Atomically record a new/reactivated/deduped upload inside a SQLite transaction. */
  recordUpload(b: {
    sha256: string;
    size: number;
    mime: string;
    ext: string | null;
    account: string;
    now: number;
  }): { outcome: 'created' | 'dedup' | 'quarantined'; row: BlobRow } {
    return this.db.transaction(() => {
      const existing = this.getBlob(b.sha256);
      if (existing) {
        if (existing.status === 'quarantined') return { outcome: 'quarantined' as const, row: existing };
        if (existing.status === 'active') {
          this.addOwner(b.sha256, b.account, b.now);
          return { outcome: 'dedup' as const, row: existing };
        }
        this.setStatus(b.sha256, 'active', b.now);
        this.addOwner(b.sha256, b.account, b.now);
        return { outcome: 'created' as const, row: this.getBlob(b.sha256)! };
      }
      this.insertBlob({
        sha256: b.sha256,
        size: b.size,
        mime: b.mime,
        ext: b.ext,
        status: 'active',
        now: b.now,
      });
      this.addOwner(b.sha256, b.account, b.now);
      return { outcome: 'created' as const, row: this.getBlob(b.sha256)! };
    })();
  }

  /** Atomically remove an owner and tombstone the blob when the owner set reaches 0. */
  deleteOwner(
    hash: string,
    account: string,
    now: number,
  ): {
    status: 'not_found' | 'quarantined' | 'deleted' | 'not_owner' | 'removed_last' | 'removed_partial';
    remaining: number;
    blob?: BlobRow;
  } {
    return this.db.transaction(() => {
      const b = this.getBlob(hash);
      if (!b) return { status: 'not_found' as const, remaining: 0 };
      if (b.status === 'quarantined') return { status: 'quarantined' as const, remaining: 0, blob: b };
      if (b.status === 'deleted') return { status: 'deleted' as const, remaining: 0, blob: b };
      if (!this.removeOwner(hash, account)) {
        return { status: 'not_owner' as const, remaining: this.countOwners(hash), blob: b };
      }
      const remaining = this.countOwners(hash);
      if (remaining === 0) {
        this.setStatus(hash, 'deleted', now);
        return { status: 'removed_last' as const, remaining: 0, blob: b };
      }
      return { status: 'removed_partial' as const, remaining, blob: b };
    })();
  }

  /** Aggregate server counts only (no accounts, hashes, or enumeration). */
  getStats(nowSec: number): { totalBlobs: number; totalBytes: number; uploads24h: number } {
    return this.db
      .prepare(
        `SELECT
           COUNT(*) AS totalBlobs,
           COALESCE(SUM(size), 0) AS totalBytes,
           COALESCE(SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END), 0) AS uploads24h
         FROM blobs
         WHERE status = 'active'`,
      )
      .get(nowSec - 86400) as { totalBlobs: number; totalBytes: number; uploads24h: number };
  }

  getOwners(hash: string): Array<{ account: string; uploaded_at: number }> {
    return this.db
      .prepare('SELECT account, uploaded_at FROM owners WHERE sha256 = ? ORDER BY uploaded_at ASC')
      .all(hash) as Array<{ account: string; uploaded_at: number }>;
  }

  listAllHashesForAccount(account: string): string[] {
    const rows = this.db.prepare('SELECT sha256 FROM owners WHERE account = ?').all(account) as Array<{ sha256: string }>;
    return rows.map((r) => r.sha256);
  }

  logAudit(action: string, target: string, reason: string, now: number): void {
    this.db.prepare('INSERT INTO audit_log (ts, action, target, reason) VALUES (?, ?, ?, ?)').run(now, action, target, reason);
  }

  recentAudit(limit = 50): Array<{ id: number; ts: number; action: string; target: string; reason: string }> {
    return this.db
      .prepare('SELECT id, ts, action, target, reason FROM audit_log ORDER BY id DESC LIMIT ?')
      .all(limit) as Array<{ id: number; ts: number; action: string; target: string; reason: string }>;
  }

  /** Quarantine a blob in SQLite (evidence hold: keeps bytes and owners intact). */
  quarantineBlob(hash: string, now: number, reason: string): BlobRow | undefined {
    return this.db.transaction(() => {
      const b = this.getBlob(hash);
      if (b) this.setStatus(hash, 'quarantined', now);
      this.logAudit('quarantine', hash, reason, now);
      return b ? this.getBlob(hash) : undefined;
    })();
  }

  /** DMCA takedown: tombstone blob + clear owners, returning prior row for URL purge. */
  takedownBlob(hash: string, now: number, reason: string): BlobRow | undefined {
    return this.db.transaction(() => {
      const b = this.getBlob(hash);
      if (b) {
        this.setStatus(hash, 'deleted', now);
        this.db.prepare('DELETE FROM owners WHERE sha256 = ?').run(hash);
      }
      this.logAudit('takedown', hash, reason, now);
      return b;
    })();
  }

  close(): void {
    this.db.close();
  }
}
