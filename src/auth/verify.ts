import dhive from '@hiveio/dhive';
import { canonicalMessage, type Verb } from './message.js';
import { sha256Utf8 } from '../util/hex.js';
import { Errors } from '../util/errors.js';
import type { KV } from '../kv/index.js';

const { Signature, Client } = dhive as any;

export interface PostingAuth {
  key_auths: [string, number][];
  weight_threshold: number;
}

export interface AccountInfo {
  posting: PostingAuth;
  reputation: string;
}

export type AccountResolver = (account: string) => Promise<AccountInfo>;

/** Recover the Hive public key once from a 130-hex signature and 32-byte digest. */
export function recoverPublicKey(sigHex: string, digest: Buffer): string {
  try {
    return Signature.fromString(sigHex).recover(digest).toString();
  } catch {
    throw Errors.authInvalid('signature decode/recover failed');
  }
}

/** Verify recovered key satisfies the account's posting weight threshold (F-12, multi-key). */
export function matchPostingWeight(recovered: string, acct: AccountInfo): void {
  let weight = 0;
  for (const [k, kw] of acct.posting.key_auths) {
    if (String(k) === recovered) weight += kw;
  }
  if (weight < acct.posting.weight_threshold) {
    throw Errors.authInvalid('signing key below posting weight threshold');
  }
}

export function digestFor(verb: Verb, hash: string, expiry: number, account: string): Buffer {
  return sha256Utf8(canonicalMessage(verb, hash, expiry, account));
}

/** Cached account resolver — posting keys + raw reputation, TTL ≤ 1h (imagehoster pattern). */
export function cachedResolver(resolver: AccountResolver, kv: KV): AccountResolver {
  return async (account: string): Promise<AccountInfo> => {
    const key = `hbsp:acct:${account}`;
    const hit = await kv.get(key);
    if (hit) {
      try {
        return JSON.parse(hit) as AccountInfo;
      } catch {
        /* fall through to fresh fetch */
      }
    }
    const info = await resolver(account);
    await kv.setEx(key, JSON.stringify(info), 3600);
    return info;
  };
}

/** Real Hive chain resolver with an ordered RPC failover list (REV 2.1). */
export function createDhiveResolver(rpcUrls: string[]): AccountResolver {
  const client = new Client(rpcUrls, { timeout: 8000, failoverThreshold: Math.min(3, rpcUrls.length) });
  return async (account: string): Promise<AccountInfo> => {
    let rows: any[];
    try {
      rows = await client.database.getAccounts([account]);
    } catch (e) {
      throw Errors.upstream('hive rpc unavailable');
    }
    const a = rows?.[0];
    if (!a) throw Errors.authInvalid('unknown account');
    return {
      posting: {
        key_auths: (a.posting.key_auths as unknown[]).map((k: any) => [String(k[0]), Number(k[1])]),
        weight_threshold: Number(a.posting.weight_threshold),
      },
      reputation: String(a.reputation ?? '0'),
    };
  };
}
