import type { Verb } from './message.js';
import { parseAuthorization, type HiveAuth } from './header.js';
import { digestFor, matchPostingWeight, recoverPublicKey, type AccountResolver } from './verify.js';
import { burnSignature } from '../policy/replay.js';
import { Errors } from '../util/errors.js';
import { HASH_RE } from '../util/hex.js';
import type { KV } from '../kv/index.js';
import type { AccountInfo } from './verify.js';

export interface GuardedAuth {
  username: string;
  expiry: number;
  sig: string;
  now: number;
  acct: AccountInfo;
}

/**
 * Full request guard: header grammar → expiry window → allowlist (if set) →
 * digest + local secp256k1 key recovery (before Hive RPC!) → account authority
 * match → (mutating verbs) burn single-use replay token.
 */
export async function requireAuth(opts: {
  header: string | undefined;
  verb: Verb;
  /** blob hash binding; '-' for list */
  hash: string;
  now: number;
  authTtlMax: number;
  listTtlMax: number;
  resolver: AccountResolver;
  kv: KV;
  replayGuard: boolean;
  allowedAccounts?: Set<string> | null;
}): Promise<GuardedAuth> {
  const parsed: HiveAuth = parseAuthorization(opts.header);
  const maxTtl = opts.verb === 'list' ? opts.listTtlMax : opts.authTtlMax;
  if (!(opts.now < parsed.expiry)) throw Errors.authExpired();
  if (parsed.expiry > opts.now + maxTtl) throw Errors.authInvalid('expiry beyond maximum window');

  if (opts.allowedAccounts && !opts.allowedAccounts.has(parsed.username)) {
    throw Errors.forbidden('account not allowed on this server');
  }

  const digest = digestFor(opts.verb, opts.hash, parsed.expiry, parsed.username);
  const recovered = recoverPublicKey(parsed.sig, digest);
  const acct = await opts.resolver(parsed.username);
  matchPostingWeight(recovered, acct);

  if (opts.replayGuard) {
    await burnSignature(opts.kv, parsed.sig, parsed.expiry, opts.now);
  }
  return { username: parsed.username, expiry: parsed.expiry, sig: parsed.sig, now: opts.now, acct };
}

/** Strict hex-hash validation for path/header-provided bindings. */
export function requireHash(value: string | undefined, what: string): string {
  if (!value || !HASH_RE.test(value)) {
    throw Errors.authInvalid(`${what} must be the 64-char lowercase hex sha256 binding`);
  }
  return value;
}
