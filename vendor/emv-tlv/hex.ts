/**
 * Hex parsing and formatting. Formatting is tolerated: hex with or without
 * spaces, mixed case, line breaks, colon/comma/underscore/dash separators, and
 * a `0x` prefix at the start of a token. Content is not: a non-hex character
 * or an odd number of digits is rejected with an error, never silently
 * repaired (a dropped digit must not shift a data block).
 *
 * Token grammar: the input is split into tokens at whitespace and the
 * separators `: , _ -`. A token is hex digits, optionally preceded by one `0x`
 * (or `0X`). A prefix anywhere else (`10x0`, `A0xB`, `0x0xAB`) is not a
 * separator: the `x` stays in place and is reported as a non-hex character.
 * A prefixed token must hold whole bytes (`0x0A`, `0x9F02`): `0xA 0xB` would
 * otherwise join two values into one byte.
 */
import { EmvError } from './errors.js';

const HEX_STRICT = /^[0-9a-fA-F]*$/;
const SEPARATORS = /[\s:,_-]+/;

interface HexScan {
  /** the digits, separators and valid prefixes removed (case kept). */
  hex: string;
  /** first grammar problem, if any. */
  error?: string;
}

/**
 * Split into tokens and strip one leading `0x` per token. A prefixed token
 * with an odd number of digits is an error. A token that breaks the grammar is
 * kept verbatim (prefix included) in `hex`, so any later hex-digit check on
 * `hex` also fails.
 */
function scanHex(input: string): HexScan {
  let hex = '';
  let error: string | undefined;
  for (const token of input.split(SEPARATORS)) {
    if (!token) continue;
    const prefixed = /^0x/i.test(token);
    const body = prefixed ? token.slice(2) : token;
    if (prefixed && !body) {
      error ??= `Invalid hex: "${token}" is a 0x prefix with no digits.`;
      hex += token;
      continue;
    }
    const bad = body.match(/[^0-9a-fA-F]/);
    if (bad) {
      error ??= /0x/i.test(body)
        ? `Invalid hex: "${token}" has a 0x prefix inside the token; 0x is only allowed at the start of a value.`
        : `Invalid hex: "${bad[0]}" is not a hex digit (in "${token}").`;
      hex += prefixed ? token : body;
      continue;
    }
    if (prefixed && body.length % 2 !== 0) {
      error ??= `Invalid hex: "${token}" has an odd number of digits after 0x; write whole bytes (e.g. 0x0${body.slice(-1)}).`;
      hex += token;
      continue;
    }
    hex += body;
  }
  return { hex, error };
}

/**
 * Strip whitespace, common separators and `0x` token prefixes; keep case.
 * Malformed tokens are kept as typed, so the result still fails a hex check:
 * this function never turns bad input into valid hex.
 */
export function normalizeHex(input: string): string {
  return scanHex(input).hex;
}

/** The first problem in a hex input (grammar, non-hex digit or odd length), or null when it is valid (empty is valid). */
export function hexInputError(input: string): string | null {
  const s = scanHex(input);
  if (s.error) return s.error;
  if (s.hex.length % 2 !== 0) return `Invalid hex: odd number of digits (${s.hex.length}). A digit is missing or extra.`;
  return null;
}

/**
 * Strict hex to bytes. Separators are stripped; anything else that is not a
 * hex digit, a misplaced 0x, or an odd number of digits throws an EmvError.
 * Empty input gives an empty array.
 */
export function hexToBytes(input: string): Uint8Array {
  const p = hexInputError(input);
  if (p) throw new EmvError(p);
  const hex = normalizeHex(input);
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  return bytes;
}

/** Bytes to upper-case hex (no separators). */
export function bytesToHex(bytes: Uint8Array | number[]): string {
  let out = '';
  for (const b of bytes) out += (b & 0xff).toString(16).padStart(2, '0');
  return out.toUpperCase();
}

/** Strict clean: normalise, then require non-empty even-length hex. Returns upper case; throws otherwise. */
export function cleanHexOrThrow(value: string, name = 'value'): string {
  const scan = scanHex(value);
  const hex = scan.hex;
  if (!hex) throw new EmvError(`${name} is empty.`);
  if (scan.error) throw new EmvError(`${name}: ${scan.error}`);
  if (!HEX_STRICT.test(hex)) throw new EmvError(`${name} contains non-hex characters.`);
  if (hex.length % 2 !== 0) throw new EmvError(`${name} has an odd number of hex digits.`);
  return hex.toUpperCase();
}

/** True when, after normalisation, the string is non-empty valid even-length hex. */
export function isValidHex(value: string): boolean {
  const scan = scanHex(value);
  return !scan.error && scan.hex.length > 0 && scan.hex.length % 2 === 0 && HEX_STRICT.test(scan.hex);
}

/** Insert a space between every byte, e.g. `9F02` -> `9F 02`. */
export function spaceBytes(hexOrText: string): string {
  const hex = normalizeHex(hexOrText).toUpperCase();
  return hex.replace(/([0-9A-F]{2})(?=[0-9A-F])/g, '$1 ').trim();
}
