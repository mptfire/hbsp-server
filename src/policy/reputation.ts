import { Errors } from '../util/errors.js';

/**
 * Standard Hive display reputation (F-09, REV 2.1 corrected — the `+25` sits
 * OUTSIDE the sign multiplication). Raw `0` = display `25`.
 */
export function hiveReputation(raw: string | number): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n === 0) return 25;
  const neg = n < 0;
  const score = Math.max(Math.log10(Math.abs(n)) - 9, 0);
  return (neg ? -score : score) * 9 + 25;
}

export function checkReputation(raw: string | number, min: number): void {
  if (hiveReputation(raw) < min) throw Errors.repTooLow();
}
