/**
 * Hex text to bytes and back, and the error the OTA library throws.
 * Ported from SimProbe.Ota/Hex.cs (IDNTEQ, MIT).
 *
 * The parser follows the C# library exactly rather than ../hex.ts: it ignores
 * whitespace, colons and dashes and nothing else, so the inspector accepts and
 * refuses the same text as the IDNTEQ C# OTA library. Formatting reuses the
 * site's byteToHex.
 */
import { byteToHex } from "../hex.ts";

/** Bad input to the composer or a packet that cannot be read. The message is meant for the user. */
export class OtaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OtaError";
  }
}

/** Text that is not hex. Kept apart from OtaError as the C# keeps FormatException apart. */
export class HexFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HexFormatError";
  }
}

/** Parse hex, ignoring spaces, colons and dashes. */
export function parseHex(text: string): Uint8Array {
  let clean = "";
  for (const c of text) if (!/\s/.test(c) && c !== ":" && c !== "-") clean += c;
  if (clean.length % 2 !== 0) throw new HexFormatError("Hex needs an even number of digits.");
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    const pair = clean.slice(i * 2, i * 2 + 2);
    if (!/^[0-9A-Fa-f]{2}$/.test(pair)) throw new HexFormatError(`"${pair}" is not hex.`);
    bytes[i] = parseInt(pair, 16);
  }
  return bytes;
}

/** Upper-case hex with no separators, as Convert.ToHexString gives. */
export function formatHex(bytes: ArrayLike<number>): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += byteToHex(bytes[i]!);
  return out;
}

/** A number as upper-case hex of at least `digits` digits (C# "X2", "X4", "X6"). */
export function hexOf(value: number, digits = 2): string {
  return value.toString(16).toUpperCase().padStart(digits, "0");
}

/** Join byte arrays (and single bytes) into one. */
export function concatBytes(...parts: (ArrayLike<number> | number)[]): Uint8Array {
  let length = 0;
  for (const p of parts) length += typeof p === "number" ? 1 : p.length;
  const out = new Uint8Array(length);
  let pos = 0;
  for (const p of parts) {
    if (typeof p === "number") out[pos++] = p;
    else {
      out.set(p, pos);
      pos += p.length;
    }
  }
  return out;
}

export function bytesEqual(a: ArrayLike<number>, b: ArrayLike<number>): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Check that a number is a byte, where the C# type system does it for us. */
export function checkByte(value: number, name: string): number {
  if (!Number.isInteger(value) || value < 0 || value > 0xff) throw new RangeError(`${name} is a byte, 0 to 255; got ${value}.`);
  return value;
}
