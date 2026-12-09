import { createHash } from 'node:crypto';

export const HASH_RE = /^[0-9a-f]{64}$/;
export const SIG_RE = /^[0-9a-f]{130}$/;
export const ACCOUNT_RE = /^(?=.{3,16}$)[a-z][a-z0-9-]+[a-z0-9](?:\.[a-z][a-z0-9-]+[a-z0-9])*$/;
export const INT_RE = /^[1-9][0-9]*$/;

export function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function sha256Utf8(msg: string): Buffer {
  return createHash('sha256').update(msg, 'utf8').digest();
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Decode(str: string): Buffer {
  const zeros: number[] = [];
  for (const c of str) {
    if (c === '1') zeros.push(0);
    else break;
  }
  const bytes: number[] = [];
  for (const c of str) {
    const v = B58.indexOf(c);
    if (v < 0) throw new Error('invalid base58 character');
    let carry = v;
    for (let i = 0; i < bytes.length; ++i) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  return Buffer.from([...zeros, ...bytes.reverse()]);
}

export function base58Encode(buf: Buffer): string {
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) ++zeros;
  const digits: number[] = [];
  for (let i = zeros; i < buf.length; ++i) {
    let carry = buf[i];
    for (let j = 0; j < digits.length; ++j) {
      carry += digits[j] * 256;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; --i) out += B58[digits[i]];
  return out;
}

/**
 * Accepts a 64-char hex sha256 OR an Ecency-style base58 entry and returns
 * lowercase hex sha256 (F-11). Two Ecency shapes exist:
 *  - `D{base58(sha256)}` → decoded 32 bytes (with a 'D' latin prefix inside the
 *    encoded string, not part of the bytes)
 *  - multihash-style base58 (0x12 0x20 prefix + 32-byte digest)
 * Anything else is rejected.
 */
export function hashEntryToHex(entry: string): string {
  const e = entry.trim().toLowerCase();
  if (HASH_RE.test(e)) return e;
  // Candidate strings: the full entry, then the entry minus a single leading
  // prefix character (Ecency's `D{base58(sha256)}` is a STRING prefix, not part
  // of the encoded number).
  const candidates = [entry.trim(), entry.trim().slice(1)];
  for (const cand of candidates) {
    try {
      const dec = base58Decode(cand);
      if (dec.length === 32) return dec.toString('hex');
      if (dec.length === 34 && dec[0] === 0x12 && dec[1] === 0x20) {
        return dec.subarray(2).toString('hex');
      }
    } catch {
      /* try next candidate */
    }
  }
  throw new Error(`unrecognised hash entry: ${entry}`);
}
