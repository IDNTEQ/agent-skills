import { UsageError } from '../common/cli';

/** An integer written as decimal, 0x-prefixed hex, or hex with an "h" suffix. */
export function parseIntValue(raw: string, what: string): number {
  const s = raw.trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s.slice(2), 16);
  if (/^[0-9a-f]+h$/i.test(s)) return parseInt(s.slice(0, -1), 16);
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  throw new UsageError(`${what} must be a number (decimal, or hex as 0x..), got "${raw}"`);
}

/** Hex text (spaces, colons and 0x prefixes allowed) to bytes; throws on anything else. */
export function hexBytes(raw: string, what: string): Uint8Array {
  const s = raw.replace(/0x/gi, '').replace(/[\s:,-]/g, '');
  if (s.length === 0) return new Uint8Array(0);
  if (!/^[0-9a-fA-F]*$/.test(s)) throw new Error(`${what} is not hex: "${raw.trim().slice(0, 40)}"`);
  if (s.length % 2) throw new Error(`${what} has an odd number of hex digits (${s.length})`);
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();

/** Text with the trailing line break a shell or file adds removed (one only). */
export const chompOne = (s: string) => s.replace(/\r?\n$/, '');
