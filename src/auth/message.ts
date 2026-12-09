export type Verb = 'upload' | 'delete' | 'list' | 'media';

/**
 * Canonical signing message — spec §3.1 (REV 2.1):
 *   hbsp:v1:<verb>:<sha256-hex>:<expiry-unix>:<account>
 * For `list`, <sha256-hex> is the literal `-`.
 */
export function canonicalMessage(verb: Verb, hash: string, expiry: number, account: string): string {
  return `hbsp:v1:${verb}:${hash}:${expiry}:${account}`;
}
