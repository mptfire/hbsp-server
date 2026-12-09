import { sha256Hex } from '../util/hex.js';
import { Errors } from '../util/errors.js';
import type { KV } from '../kv/index.js';

/**
 * Single-use replay guard (E-02, REV 2.1): mutating verbs (`upload`, `delete`)
 * burn `sha256(sig)` in Redis immediately AFTER cryptographic verification
 * succeeds and BEFORE body read / storage write, so concurrent identical PUTs
 * fail fast. Clients mint a fresh signature per retry.
 */
export async function burnSignature(
  kv: KV,
  sig: string,
  expiry: number,
  now: number,
): Promise<void> {
  const ttl = Math.max(1, expiry - now);
  const ok = await kv.setNxEx(`hbsp:sig:${sha256Hex(sig)}`, '1', ttl);
  if (!ok) throw Errors.authReplayed();
}
