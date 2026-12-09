import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { hashEntryToHex, ACCOUNT_RE } from '../util/hex.js';
import { Errors } from '../util/errors.js';

interface ListSnapshot {
  accounts: Set<string>;
  hashes: Set<string>;
  domains: Set<string>;
}

/**
 * Moderation blacklists (spec §7.2): remote-updatable JSON in Ecency's shapes
 * (`accounts` / `images` / `domains`), merged with local override files.
 * Applied at BOTH ingest and serve. Resilience (F-11): per-URL snapshots retain
 * the last-known-good list on transient fetch failures while allowing removals
 * when a fetch succeeds; malformed entries are skipped individually.
 * `domains` is parsed/reserved for phase 2+ (no /p/ proxy in v1).
 */
export class Blacklist {
  public accounts = new Set<string>();
  public hashes = new Set<string>();
  public domains = new Set<string>();
  private snapshots = new Map<string, ListSnapshot>();

  constructor(
    private urls: string[] = [],
    private localDir?: string,
    private log: { warn: (m: string) => void } = console,
  ) {}

  private parsePayload(j: any, source: string): ListSnapshot {
    const accounts = new Set<string>();
    const hashes = new Set<string>();
    const domains = new Set<string>();
    for (const a of j?.accounts ?? []) {
      const s = String(a).trim().toLowerCase();
      if (ACCOUNT_RE.test(s)) accounts.add(s);
    }
    for (const h of j?.images ?? []) {
      try {
        hashes.add(hashEntryToHex(String(h)));
      } catch (e: any) {
        this.log.warn(`blacklist bad image entry in ${source}: ${e?.message}`);
      }
    }
    for (const d of j?.domains ?? []) {
      const s = String(d).trim().toLowerCase();
      if (s) domains.add(s);
    }
    return { accounts, hashes, domains };
  }

  /** Fetch remote lists + merge local overrides. Never wipes a failing URL's last-known-good list. */
  async refresh(): Promise<void> {
    for (const url of this.urls) {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const j = (await res.json()) as any;
        this.snapshots.set(url, this.parsePayload(j, url));
      } catch (e: any) {
        this.log.warn(`blacklist refresh failed for ${url}: ${e?.message} — keeping last-known-good`);
      }
    }
    const accounts = new Set<string>();
    const hashes = new Set<string>();
    const domains = new Set<string>();
    for (const snap of this.snapshots.values()) {
      for (const a of snap.accounts) accounts.add(a);
      for (const h of snap.hashes) hashes.add(h);
      for (const d of snap.domains) domains.add(d);
    }
    this.accounts = accounts;
    this.hashes = hashes;
    this.domains = domains;
    this.mergeLocalDir();
  }

  private mergeLocalDir(): void {
    if (!this.localDir) return;
    let files: string[];
    try {
      files = readdirSync(this.localDir).filter((f) => f.endsWith('.json'));
    } catch {
      return; // dir absent — fine
    }
    for (const f of files) {
      try {
        const j = JSON.parse(readFileSync(join(this.localDir, f), 'utf8')) as any;
        const snap = this.parsePayload(j, f);
        for (const a of snap.accounts) this.accounts.add(a);
        for (const h of snap.hashes) this.hashes.add(h);
        for (const d of snap.domains) this.domains.add(d);
      } catch (e: any) {
        this.log.warn(`local blacklist file unreadable: ${f}: ${e?.message}`);
      }
    }
  }

  checkAccount(account: string): void {
    if (this.accounts.has(account)) throw Errors.accountBlacklisted();
  }

  /** ingest-side check (throws 403) */
  checkHash(hash: string): void {
    if (this.hashes.has(hash)) throw Errors.blobBlacklisted();
  }

  /** serve-side check (returns; route maps to 451/404) */
  isHashBlocked(hash: string): boolean {
    return this.hashes.has(hash);
  }
}
