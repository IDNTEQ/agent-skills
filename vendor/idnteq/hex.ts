/**
 * Hex parsing / formatting for the IDNTEQ tools. Formatting is tolerated: hex
 * with/without spaces, mixed case, line breaks, colon/comma/underscore/dash
 * separators, and a `0x` prefix at the start of a token. Content is not: a
 * non-hex character or an odd number of digits is rejected with an error, never
 * silently repaired (a dropped digit must not shift a key or a data block).
 *
 * Token grammar: the input is split into tokens at whitespace and the
 * separators `: , _ -`. A token is hex digits, optionally preceded by one `0x`
 * (or `0X`). A prefix anywhere else (`10x0`, `A0xB`, `0x0xAB`) is not a
 * separator: the `x` stays in place and is reported as a non-hex character.
 * A prefixed token must hold whole bytes (`0x0A`, `0x9F02`): `0xA 0xB` would
 * otherwise join two values into one byte.
 *
 * From the idnteq.net EMV tools. Dependency-free.
 */

import { EmvError, problemError, type Problem } from './errors';

const HEX_STRICT = /^[0-9a-fA-F]*$/;
const SEPARATORS = /[\s:,_-]+/;

interface HexScan {
  /** the digits, separators and valid prefixes removed (case kept). */
  hex: string;
  /** first grammar problem, if any. */
  error?: Problem;
}

/**
 * Split into tokens and strip one leading `0x` per token. With `wholeBytes`
 * (byte parsing), a prefixed token with an odd number of digits is an error.
 * A token that breaks the grammar is kept verbatim (prefix included) in `hex`,
 * so any later hex-digit check on `hex` also fails.
 */
function scanHex(input: string, wholeBytes: boolean): HexScan {
  let hex = '';
  let error: Problem | undefined;
  for (const token of input.split(SEPARATORS)) {
    if (!token) continue;
    const prefixed = /^0x/i.test(token);
    const body = prefixed ? token.slice(2) : token;
    if (prefixed && !body) {
      error ??= { code: 'hex.prefixNoDigits', message: `Invalid hex: "${token}" is a 0x prefix with no digits.`, params: { token } };
      hex += token;
      continue;
    }
    const bad = body.match(/[^0-9a-fA-F]/);
    if (bad) {
      if (!error) {
        error = /0x/i.test(body)
          ? { code: 'hex.prefixInside', message: `Invalid hex: "${token}" has a 0x prefix inside the token; 0x is only allowed at the start of a value.`, params: { token } }
          : { code: 'hex.notHexDigit', message: `Invalid hex: "${bad[0]}" is not a hex digit (in "${token}").`, params: { char: bad[0], token } };
      }
      hex += prefixed ? token : body;
      continue;
    }
    if (prefixed && wholeBytes && body.length % 2 !== 0) {
      error ??= { code: 'hex.prefixOddDigits', message: `Invalid hex: "${token}" has an odd number of digits after 0x; write whole bytes (e.g. 0x0${body.slice(-1)}).`, params: { token, last: body.slice(-1) } };
      hex += token;
      continue;
    }
    hex += body;
  }
  return { hex, error };
}

/**
 * Strip whitespace + common separators and `0x` token prefixes, keep case.
 * Malformed tokens are kept as typed, so the result still fails a hex check:
 * this function never turns bad input into valid hex.
 */
export function normalizeHex(input: string): string {
  return scanHex(input, true).hex;
}

/** The first problem in a hex input (grammar, non-hex digit or odd length) with its code, or null when it is valid (empty is valid). */
export function hexInputProblem(input: string): Problem | null {
  const s = scanHex(input, true);
  if (s.error) return s.error;
  if (s.hex.length % 2 !== 0) return { code: 'hex.oddLength', message: `Invalid hex: odd number of digits (${s.hex.length}). A digit is missing or extra.`, params: { n: s.hex.length } };
  return null;
}

/** The first problem in a hex input (grammar, non-hex digit or odd length), or null when it is valid (empty is valid). */
export function hexInputError(input: string): string | null {
  return hexInputProblem(input)?.message ?? null;
}

/**
 * Strict hex -> Uint8Array. Separators are stripped; anything else that is not
 * a hex digit, a misplaced 0x, or an odd number of digits throws. Empty input
 * gives an empty array.
 */
export function hexToBytes(input: string): Uint8Array {
  const p = hexInputProblem(input);
  if (p) throw problemError(p);
  const hex = normalizeHex(input);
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

/** Strict clean: normalise, then require non-empty even-length hex. Throws. */
export function cleanHexOrThrow(value: string, name = 'value'): string {
  const scan = scanHex(value, true);
  const hex = scan.hex;
  if (!hex) throw new Error(`${name} is empty.`);
  if (scan.error) throw new Error(`${name}: ${scan.error.message}`);
  if (!HEX_STRICT.test(hex)) throw new Error(`${name} contains non-hex characters.`);
  if (hex.length % 2 !== 0) throw new Error(`${name} has an odd number of hex digits.`);
  return hex.toUpperCase();
}

/** True when, after normalisation, the string is non-empty valid even-length hex. */
export function isValidHex(value: string): boolean {
  const scan = scanHex(value, true);
  return !scan.error && scan.hex.length > 0 && scan.hex.length % 2 === 0 && HEX_STRICT.test(scan.hex);
}

/** Insert a space between every byte, e.g. `9F02` -> `9F 02`. */
export function spaceBytes(hexOrText: string): string {
  const hex = normalizeHex(hexOrText).toUpperCase();
  return hex.replace(/([0-9A-F]{2})(?=[0-9A-F])/g, '$1 ').trim();
}

/** BigInt from hex (any number of digits, so `0x3` is allowed). Empty -> 0n. Non-hex or a misplaced 0x throws. */
export function hexToBigInt(input: string): bigint {
  const scan = scanHex(input, false);
  if (scan.error) throw problemError(scan.error);
  const hex = scan.hex;
  if (hex.length === 0) return 0n;
  return BigInt('0x' + hex);
}

/** BigInt -> upper-case hex, optionally left-padded to `padBytes` bytes. */
export function bigIntToHex(value: bigint, padBytes?: number): string {
  let hex = value.toString(16).toUpperCase();
  if (hex.length % 2 !== 0) hex = '0' + hex;
  if (padBytes !== undefined && hex.length < padBytes * 2) {
    hex = hex.padStart(padBytes * 2, '0');
  }
  return hex;
}

/** XOR two equal-length byte arrays. */
export function xorBytes(a: Uint8Array | number[], b: Uint8Array | number[]): Uint8Array {
  if (a.length !== b.length) {
    throw new Error(`Cannot XOR arrays of different lengths (${a.length} vs ${b.length}).`);
  }
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = (a[i]! ^ b[i]!) & 0xff;
  return out;
}

/** Square-and-multiply modular exponentiation (raw RSA / EMV cert recovery). */
export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod === 0n) throw new EmvError('hex.modulusZero', 'Modulus is zero.');
  let result = 1n % mod; // 0 when mod is 1
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    base = (base * base) % mod;
    exp >>= 1n;
  }
  return result;
}
