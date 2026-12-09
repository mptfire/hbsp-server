import { Errors } from '../util/errors.js';
import type { KV } from '../kv/index.js';

/**
 * Two-phase quota (F-09, REV 2.1):
 *  - precheck(): read-only sliding-window check BEFORE the body is read → 429
 *  - commit():   atomic increment ONLY when a NEW blob is persisted
 *    (dedup 200s and 409s are never charged)
 * Plus a per-account burst limiter against uncharged floods.
 */
export class Quota {
  constructor(
    private kv: KV,
    private weekly = 700,
    private burstPerMin = 60,
  ) {}

  private windowKey(account: string): string {
    return `hbsp:quota:${account}`;
  }

  async precheck(account: string, nowSec: number): Promise<void> {
    const burst = await this.kv.incrEx(`hbsp:burst:${account}`, 60);
    if (burst > this.burstPerMin) throw Errors.quota();
    const wk = this.windowKey(account);
    await this.kv.zremrangeByScore(wk, '-inf', String(nowSec - 7 * 86400));
    const n = await this.kv.zcard(wk);
    if (n >= this.weekly) throw Errors.quota();
  }

  async commit(account: string, nowSec: number): Promise<void> {
    const wk = this.windowKey(account);
    await this.kv.zadd(wk, nowSec, `${nowSec}:${Math.random().toString(36).slice(2)}`);
    await this.kv.pexpire(wk, 8 * 86400 * 1000);
  }
}
