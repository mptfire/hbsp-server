import { ACCOUNT_RE, INT_RE, SIG_RE } from '../util/hex.js';
import { Errors } from '../util/errors.js';

export interface HiveAuth {
  username: string;
  expiry: number;
  sig: string;
}

/**
 * Strict parser for:
 *   Authorization: Hive username=<account> expiry=<unix> sig=<130-char-lowercase-hex>
 * (spec §3.1 REV 2.1 — strict grammar per F-08: no duplicates, canonical integers,
 *  lowercase hex signatures, valid Hive account names.)
 */
export function parseAuthorization(value: string | undefined): HiveAuth {
  if (!value) throw Errors.authRequired();
  const m = /^Hive\s+(.*)$/.exec(value);
  if (!m) throw Errors.authInvalid('scheme must be Hive');
  const parts = m[1].trim().split(/\s+/);
  if (parts.length !== 3) throw Errors.authInvalid('expected exactly 3 parameters');
  const kv = new Map<string, string>();
  for (const p of parts) {
    const i = p.indexOf('=');
    if (i <= 0) throw Errors.authInvalid(`malformed parameter: ${p}`);
    const k = p.slice(0, i);
    const v = p.slice(i + 1);
    if (kv.has(k)) throw Errors.authInvalid(`duplicate parameter: ${k}`);
    kv.set(k, v);
  }
  if (!kv.has('username') || !kv.has('expiry') || !kv.has('sig')) {
    throw Errors.authInvalid('required fields: username, expiry, sig');
  }
  const username = kv.get('username') as string;
  if (!ACCOUNT_RE.test(username)) throw Errors.authInvalid('username grammar');
  const expiryStr = kv.get('expiry') as string;
  if (!INT_RE.test(expiryStr)) throw Errors.authInvalid('expiry grammar (canonical integer)');
  const sig = kv.get('sig') as string;
  if (!SIG_RE.test(sig)) throw Errors.authInvalid('sig grammar (130 lowercase hex)');
  return { username, expiry: Number(expiryStr), sig };
}
