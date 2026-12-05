/**
 * Hex parsing / formatting for the crypto helpers (./crypto.ts). Formatting is tolerated: hex
 * with/without spaces, `0x` prefixes, mixed case, line breaks, and colon/comma/underscore/dash
 * separators are normalised. Content is not: a non-hex character or an odd number of digits is
 * rejected with an error, never silently repaired.
 */


/** Strip whitespace + common separators, drop `0x` prefixes, keep case. */
export function normalizeHex(input: string): string {
  return input.replace(/0x/gi, ' ').replace(/[\s:,_-]+/g, '');
}

/**
 * Strict hex -> Uint8Array. Separators are stripped; anything else that is not
 * a hex digit, or an odd number of digits, throws. Empty input gives an empty
 * array.
 */
export function hexToBytes(input: string): Uint8Array {
  const hex = normalizeHex(input);
  const bad = hex.match(/[^0-9a-fA-F]/);
  if (bad) {
    throw new Error(`Invalid hex: "${bad[0]}" is not a hex digit (position ${bad.index! + 1} after removing separators).`);
  }
  if (hex.length % 2 !== 0) {
    throw new Error(`Invalid hex: odd number of digits (${hex.length}). A digit is missing or extra.`);
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  return bytes;
}

/** Uint8Array | number[] -> upper-case hex (no separators). */
export function bytesToHex(bytes: Uint8Array | number[]): string {
  let out = '';
  for (const b of bytes) out += (b & 0xff).toString(16).padStart(2, '0');
  return out.toUpperCase();
}

