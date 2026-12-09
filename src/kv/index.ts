/**
 * Key-value interface used for ALL ephemeral state (spec §5 REV 2.1):
 * sliding-window quotas, posting-key/rep caches, blacklist caches, replay guard.
 * NOT durable by design — durable state lives in SQLite.
 */
export interface KV {
  get(key: string): Promise<string | null>;
  setEx(key: string, value: string, ttlSec: number): Promise<void>;
  setNxEx(key: string, value: string, ttlSec: number): Promise<boolean>;
  incrEx(key: string, ttlSec: number): Promise<number>;
  zremrangeByScore(key: string, min: string, max: string): Promise<void>;
  zcard(key: string): Promise<number>;
  zadd(key: string, score: number, member: string): Promise<void>;
  pexpire(key: string, ms: number): Promise<void>;
}

interface Entry {
  v: string;
  exp: number | null;
}

export class MemoryKV implements KV {
  private kv = new Map<string, Entry>();
  private zsets = new Map<string, Map<string, number>>();
  private zexp = new Map<string, number>();

  private alive(e: Entry | undefined): e is Entry {
    return !!e && (e.exp === null || e.exp > Date.now());
  }

  async get(key: string): Promise<string | null> {
    const e = this.kv.get(key);
    return this.alive(e) ? e.v : null;
  }

  async setEx(key: string, value: string, ttlSec: number): Promise<void> {
    this.kv.set(key, { v: value, exp: Date.now() + ttlSec * 1000 });
  }

  async setNxEx(key: string, value: string, ttlSec: number): Promise<boolean> {
    if (this.alive(this.kv.get(key))) return false;
    this.kv.set(key, { v: value, exp: Date.now() + ttlSec * 1000 });
    return true;
  }

  async incrEx(key: string, ttlSec: number): Promise<number> {
    const prev = this.kv.get(key);
    const alive = this.alive(prev);
    const n = (alive ? Number(prev.v) || 0 : 0) + 1;
    const exp = alive ? prev.exp : Date.now() + ttlSec * 1000;
    this.kv.set(key, { v: String(n), exp });
    return n;
  }

  private sweepZ(key: string): Map<string, number> {
    const exp = this.zexp.get(key);
    if (exp !== undefined && exp <= Date.now()) {
      this.zsets.delete(key);
      this.zexp.delete(key);
    }
    let s = this.zsets.get(key);
    if (!s) {
      s = new Map();
      this.zsets.set(key, s);
    }
    return s;
  }

  async zremrangeByScore(key: string, min: string, max: string): Promise<void> {
    this.sweepZ(key);
    const s = this.zsets.get(key);
    if (!s) return;
    const lo = min === '-inf' ? -Infinity : Number(min);
    const hi = max === '+inf' ? Infinity : Number(max);
    for (const [m, sc] of s) if (sc >= lo && sc <= hi) s.delete(m);
  }

  async zcard(key: string): Promise<number> {
    return this.sweepZ(key).size;
  }

  async zadd(key: string, score: number, member: string): Promise<void> {
    this.sweepZ(key).set(member, score);
  }

  async pexpire(key: string, ms: number): Promise<void> {
    this.zexp.set(key, Date.now() + ms);
  }
}

/** Real Redis adapter (ioredis) — used only when REDIS_URL is configured. */
export async function createRedisKV(
  url: string,
  log?: { warn: (obj: unknown, msg: string) => void },
): Promise<KV> {
  const mod: any = await import('ioredis');
  const Redis = mod.default ?? mod;
  const r = new Redis(url, { maxRetriesPerRequest: 2 });
  r.on('error', (err: Error) => {
    log?.warn({ err: err.message }, 'redis connection error');
  });
  return {
    async get(key) {
      return r.get(key);
    },
    async setEx(key, value, ttlSec) {
      await r.set(key, value, 'EX', ttlSec);
    },
    async setNxEx(key, value, ttlSec) {
      const res = await r.set(key, value, 'EX', ttlSec, 'NX');
      return res === 'OK';
    },
    async incrEx(key, ttlSec) {
      const lua = "local n = redis.call('INCR', KEYS[1]); if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end; return n";
      return Number(await r.eval(lua, 1, key, ttlSec));
    },
    async zremrangeByScore(key, min, max) {
      await r.zremrangebyscore(key, min, max);
    },
    async zcard(key) {
      return r.zcard(key);
    },
    async zadd(key, score, member) {
      await r.zadd(key, String(score), member);
    },
    async pexpire(key, ms) {
      await r.pexpire(key, ms);
    },
  };
}
