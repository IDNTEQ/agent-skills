/**
 * ISO 9564-1 PIN blocks, formats 0–4: build, decode, and encrypt / decrypt
 * under a test PIN key.
 *
 *   Format 0: 0 | N | PIN | F fill, XOR PAN field 0000 + 12 rightmost PAN digits
 *             excluding the check digit.
 *   Format 1: 1 | N | PIN | fill (transaction field / random 0–F). No PAN.
 *   Format 2: 2 | N | PIN | F fill. No PAN (ICC offline PIN, VERIFY command).
 *   Format 3: 3 | N | PIN | random A–F fill, XOR the format 0 PAN field.
 *   Format 4 (AES, 16 bytes): PIN field 4 | N | PIN | A fill to 16 digits |
 *             16 random digits; PAN field M | PAN (12 digits minimum, left
 *             zero-padded) | 0 fill, M = PAN length − 12. Enciphered block
 *             = E(K, E(K, PIN field) XOR PAN field).
 *
 * Formats 0–3 are encrypted with DES / TDES (ECB, one 8-byte block); format 4
 * with AES (16, 24 or 32-byte key). PIN length 4–12 digits.
 */
import { hexToBytes, bytesToHex, normalizeHex } from './hex';
import { tdesEncryptBlock, tdesDecryptBlock, aesEncryptBlock, aesDecryptBlock } from './crypto';
import { EmvError } from './errors';

export type PinFormat = 0 | 1 | 2 | 3 | 4;
export const PIN_FORMATS: { id: PinFormat; label: string }[] = [
  { id: 0, label: 'ISO 9564 format 0 (ANSI X9.8, PAN-bound)' },
  { id: 1, label: 'ISO 9564 format 1 (no PAN)' },
  { id: 2, label: 'ISO 9564 format 2 (ICC offline PIN)' },
  { id: 3, label: 'ISO 9564 format 3 (PAN-bound, random A–F fill)' },
  { id: 4, label: 'ISO 9564 format 4 (AES, PAN-bound)' },
];
export const usesPan = (f: PinFormat) => f === 0 || f === 3 || f === 4;
export const randomFill = (f: PinFormat) => f === 1 || f === 3 || f === 4;

function digitsOnly(value: string, what: string): string {
  const v = value.replace(/[\s-]+/g, '');
  if (!/^\d*$/.test(v)) throw new EmvError('pin.digitsOnly', `${what} must be digits only.`, { field: what === 'The PIN' ? 'PIN' : 'PAN' });
  return v;
}

function checkPin(pin: string): string {
  const p = digitsOnly(pin, 'The PIN');
  if (p.length < 4 || p.length > 12) throw new EmvError('pin.pinLength', `The PIN must be 4 to 12 digits (got ${p.length}).`, { got: p.length });
  return p;
}

/** Format 0/3 PAN field: 0000 + the 12 rightmost PAN digits excluding the check digit (zero-padded on the left). */
export function panField03(pan: string): string {
  const p = digitsOnly(pan, 'The PAN');
  if (p.length < 2 || p.length > 19) throw new EmvError('pin.panLength', `The PAN must be 2 to 19 digits (got ${p.length}).`, { min: 2, got: p.length });
  return '0000' + p.slice(0, -1).slice(-12).padStart(12, '0');
}

/** Format 4 PAN field (16 bytes). */
export function panField4(pan: string): string {
  const p = digitsOnly(pan, 'The PAN');
  if (p.length < 1 || p.length > 19) throw new EmvError('pin.panLength', `The PAN must be 1 to 19 digits (got ${p.length}).`, { min: 1, got: p.length });
  return (String(Math.max(0, p.length - 12)) + p.padStart(12, '0')).padEnd(32, '0');
}

function randomHex(n: number, alphabet: string): string {
  const r = new Uint8Array(n);
  globalThis.crypto.getRandomValues(r);
  return Array.from(r, (x) => alphabet[x % alphabet.length]).join('');
}

const xorHex = (a: string, b: string) => bytesToHex(Array.from(hexToBytes(a), (x, i) => x ^ hexToBytes(b)[i]!));

export interface BuildInput {
  format: PinFormat;
  pin: string;
  pan?: string;
  /** fill digits for formats 1 and 3 (and the 16 random digits of format 4); random when blank. */
  fill?: string;
  /** test PIN key: DES/TDES (8/16/24 bytes) for formats 0–3, AES (16/24/32) for format 4. */
  keyHex?: string;
}
export interface BuildResult {
  format: PinFormat;
  /** plain PIN field (format 4: the 16-byte PIN field). */
  pinField: string;
  panField?: string;
  /** clear PIN block (formats 0–3); for format 4 the clear value is the PIN field. */
  clearBlock: string;
  fillUsed: string;
  /** format 4 intermediate blocks, when a key is given. */
  intermediateA?: string;
  intermediateB?: string;
  encrypted?: string;
}

function fillFor(format: PinFormat, pinLen: number, fill: string | undefined): string {
  const f = normalizeHex(fill ?? '').toUpperCase();
  if (format === 0 || format === 2) return 'F'.repeat(14 - pinLen);
  if (format === 4) {
    if (!f) return randomHex(16, '0123456789ABCDEF');
    if (!/^[0-9A-F]{16}$/.test(f)) throw new EmvError('pin.fill4', 'The format 4 random fill is 16 hex digits.');
    return f;
  }
  const n = 14 - pinLen;
  if (!f) return format === 3 ? randomHex(n, 'ABCDEF') : randomHex(n, '0123456789ABCDEF');
  if (f.length !== n) throw new EmvError('pin.fillLength', `The fill is ${n} hex digits for a ${pinLen}-digit PIN (got ${f.length}).`, { n, pinLen, got: f.length });
  if (format === 3 && !/^[A-F]+$/.test(f)) throw new EmvError('pin.fill3', 'Format 3 fill digits must be A–F.');
  if (!/^[0-9A-F]+$/.test(f)) throw new EmvError('pin.fillHex', 'Fill digits must be hex.');
  return f;
}

function checkKey(keyHex: string, format: PinFormat): number[] {
  const k = Array.from(hexToBytes(keyHex));
  const ok = format === 4 ? [16, 24, 32] : [8, 16, 24];
  if (!ok.includes(k.length)) throw format === 4
    ? new EmvError('pin.keyAes', `Format 4 uses an AES key of 16, 24 or 32 bytes (got ${k.length}).`, { got: k.length })
    : new EmvError('pin.keyDes', `Formats 0–3 use a DES / TDES key of 8, 16 or 24 bytes (got ${k.length}).`, { got: k.length });
  return k;
}

export function buildPinBlock(input: BuildInput): BuildResult {
  const { format } = input;
  const pin = checkPin(input.pin);
  const fill = fillFor(format, pin.length, input.fill);
  const key = input.keyHex && normalizeHex(input.keyHex) ? checkKey(input.keyHex, format) : null;
  if (format === 4) {
    const pinField = '4' + pin.length.toString(16).toUpperCase() + pin + 'A'.repeat(14 - pin.length) + fill;
    const panField = panField4(input.pan ?? '');
    const res: BuildResult = { format, pinField, panField, clearBlock: pinField, fillUsed: fill };
    if (key) {
      const a = bytesToHex(aesEncryptBlock(key, hexToBytes(pinField)));
      const b = xorHex(a, panField);
      res.intermediateA = a;
      res.intermediateB = b;
      res.encrypted = bytesToHex(aesEncryptBlock(key, hexToBytes(b)));
    }
    return res;
  }
  const pinField = String(format) + pin.length.toString(16).toUpperCase() + pin + (format === 0 || format === 2 ? 'F'.repeat(14 - pin.length) : fill);
  const panField = usesPan(format) ? panField03(input.pan ?? '') : undefined;
  const clearBlock = panField ? xorHex(pinField, panField) : pinField;
  const res: BuildResult = { format, pinField, panField, clearBlock, fillUsed: format === 0 || format === 2 ? 'F'.repeat(14 - pin.length) : fill };
  if (key) res.encrypted = bytesToHex(tdesEncryptBlock(key, hexToBytes(clearBlock)));
  return res;
}

export interface DecodeInput {
  /** clear PIN block (8 bytes, formats 0–3), clear format 4 PIN field (16 bytes), or an encrypted block when keyHex is set. */
  blockHex: string;
  pan?: string;
  keyHex?: string;
}
export interface DecodeResult {
  format: number;
  pin: string;
  pinLength: number;
  fill: string;
  pinField: string;
  panField?: string;
  /** the clear PIN block after decryption (formats 0–3). */
  clearBlock?: string;
  /** structure problems: a decode with problems is not a valid PIN block. */
  problems: string[];
}

function readPinField(field: string, problems: string[]): { format: number; pin: string; len: number; fill: string } {
  const format = parseInt(field[0]!, 16);
  const len = parseInt(field[1]!, 16);
  if (len < 4 || len > 12) problems.push(`PIN length nibble is ${field[1]} (${len}); a PIN is 4 to 12 digits.`);
  const n = Math.min(Math.max(len, 0), 14);
  const pin = field.slice(2, 2 + n);
  if (!/^\d*$/.test(pin)) problems.push(`The PIN digits ${pin} are not all 0–9: wrong PAN, wrong key or not this format.`);
  const fill = format === 4 ? field.slice(2 + n, 16) : field.slice(2 + n);
  if ((format === 0 || format === 2) && !/^F*$/.test(fill)) problems.push(`Format ${format} fill must be all F; got ${fill}.`);
  if (format === 3 && !/^[A-F]*$/.test(fill)) problems.push(`Format 3 fill must be A–F; got ${fill}.`);
  if (format === 4 && !/^A*$/.test(fill)) problems.push(`Format 4 fill (before the random part) must be all A; got ${fill}.`);
  return { format, pin, len, fill: format === 4 ? fill + field.slice(16) : fill };
}

export function decodePinBlock(input: DecodeInput): DecodeResult {
  const block = normalizeHex(input.blockHex).toUpperCase();
  const bytes = hexToBytes(block);
  const key = input.keyHex && normalizeHex(input.keyHex) ? Array.from(hexToBytes(input.keyHex)) : null;
  const problems: string[] = [];
  if (bytes.length === 16) {
    if (!key) {
      const f = readPinField(block, problems);
      if (f.format !== 4) problems.push(`Control nibble is ${block[0]}; a 16-byte clear PIN field is format 4.`);
      return { format: f.format, pin: f.pin, pinLength: f.len, fill: f.fill, pinField: block, problems };
    }
    checkKey(input.keyHex!, 4);
    const panField = panField4(input.pan ?? '');
    const b = bytesToHex(aesDecryptBlock(key, bytes));
    const pinField = bytesToHex(aesDecryptBlock(key, hexToBytes(xorHex(b, panField))));
    const f = readPinField(pinField, problems);
    if (f.format !== 4) problems.push(`Control nibble is ${pinField[0]} after decryption, not 4: wrong key or wrong PAN.`);
    return { format: f.format, pin: f.pin, pinLength: f.len, fill: f.fill, pinField, panField, problems };
  }
  if (bytes.length !== 8) throw new EmvError('pin.blockLength', `A PIN block is 8 bytes (formats 0–3) or 16 bytes (format 4); got ${bytes.length}.`, { got: bytes.length });
  if (key) checkKey(input.keyHex!, 0);
  const clear = key ? bytesToHex(tdesDecryptBlock(key, bytes)) : block;
  const format = parseInt(clear[0]!, 16);
  if (format > 3) {
    problems.push(`Control nibble is ${clear[0]}: not an ISO 9564 format 0–3 block${key ? ' (wrong key?)' : ''}.`);
    return { format, pin: '', pinLength: 0, fill: '', pinField: clear, clearBlock: clear, problems };
  }
  const panField = usesPan(format as PinFormat) ? panField03(input.pan ?? '') : undefined;
  const pinField = panField ? xorHex(clear, panField) : clear;
  const f = readPinField(pinField, problems);
  return { format, pin: f.pin, pinLength: f.len, fill: f.fill, pinField, panField, clearBlock: clear, problems };
}
