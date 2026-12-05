/**
 * Value decoders for EMV data objects defined in EMV 4.4 Book 3 and Book 4.
 *
 *  - Structured values: AFL (94), CVM List (8E), CVM Results (9F34). Each
 *    decoder returns a one-line summary, detail lines and problems (values
 *    that break the rules of the cited section). It never guesses.
 *  - Bitmaps: AIP (82), AUC (9F07), TVR (95), TSI (9B), CID (9F27), Terminal
 *    Capabilities (9F33), Additional Terminal Capabilities (9F40), as
 *    declarative bit maps plus `decodeBits()`, which names every set bit and
 *    reports set bits that the map does not name.
 *
 * Payment-system-specific layouts (for example the contents of Issuer
 * Application Data, 9F10) are not included.
 */
import { hexToBytes } from '../hex.js';

export interface FieldDecode {
  summary?: string;
  details: string[];
  problems: string[];
}

const h2 = (b: number) => b.toString(16).padStart(2, '0').toUpperCase();
const toBytes = (v: Uint8Array | string): Uint8Array => (typeof v === 'string' ? hexToBytes(v) : v);

/**
 * Application File Locator, EMV 4.4 Book 3 §10.2: one or more 4-byte entries.
 *   byte 1: SFI in b8–b4 (1–30), b3–b1 = 000
 *   byte 2: first record number (≥ 1)
 *   byte 3: last record number (≥ first)
 *   byte 4: number of records, from the first, used in offline data
 *           authentication (≤ last − first + 1)
 */
export function decodeAfl(value: Uint8Array | string): FieldDecode {
  const b = toBytes(value);
  const out: FieldDecode = { details: [], problems: [] };
  if (b.length === 0) { out.problems.push('Empty AFL: at least one 4-byte entry is needed (Book 3 §10.2)'); return out; }
  if (b.length % 4 !== 0) { out.problems.push(`AFL length ${b.length} is not a multiple of 4 (Book 3 §10.2)`); return out; }
  let records = 0, oda = 0;
  for (let i = 0; i < b.length; i += 4) {
    const n = i / 4 + 1;
    const sfi = b[i]! >> 3, first = b[i + 1]!, last = b[i + 2]!, auth = b[i + 3]!;
    const bad: string[] = [];
    if (b[i]! & 0x07) bad.push(`byte 1 low bits are ${(b[i]! & 7).toString(2).padStart(3, '0')}, not 000`);
    if (sfi < 1 || sfi > 30) bad.push(`SFI ${sfi} is outside 1–30`);
    if (first === 0) bad.push('first record 0 (records start at 1)');
    if (last < first) bad.push(`last record ${last} is before first record ${first}`);
    else if (auth > last - first + 1) bad.push(`${auth} records for offline data authentication, but the range has only ${last - first + 1}`);
    const range = first === last ? `record ${first}` : `records ${first}–${last}`;
    out.details.push(`Entry ${n}: SFI ${sfi}, ${range}, ${auth} for offline data authentication`);
    for (const x of bad) out.problems.push(`AFL entry ${n} (${h2(b[i]!)}${h2(first)}${h2(last)}${h2(auth)}): ${x}`);
    if (!bad.length) { records += last - first + 1; oda += auth; }
  }
  if (!out.problems.length) out.summary = `${b.length / 4} entr${b.length === 4 ? 'y' : 'ies'}, ${records} record${records === 1 ? '' : 's'} to read, ${oda} used for offline data authentication`;
  return out;
}

/**
 * CVM codes (CV Rule byte 1, b6–b1), EMV 4.4 Book 3 Annex C3, Table 43.
 * 06–0F (biometrics) are new in EMV 4.4; older versions list them as RFU.
 */
export function cvmMethod(code: number): string {
  const c = code & 0x3f;
  const named: Record<number, string> = {
    0x00: 'Fail CVM processing',
    0x01: 'Plaintext PIN verification performed by ICC',
    0x02: 'Enciphered PIN verified online',
    0x03: 'Plaintext PIN verification performed by ICC and signature (paper)',
    0x04: 'Enciphered PIN verification performed by ICC',
    0x05: 'Enciphered PIN verification performed by ICC and signature (paper)',
    0x06: 'Facial biometric verified offline (by ICC) (EMV 4.4)',
    0x07: 'Facial biometric verified online (EMV 4.4)',
    0x08: 'Finger biometric verified offline (by ICC) (EMV 4.4)',
    0x09: 'Finger biometric verified online (EMV 4.4)',
    0x0a: 'Palm biometric verified offline (by ICC) (EMV 4.4)',
    0x0b: 'Palm biometric verified online (EMV 4.4)',
    0x0c: 'Iris biometric verified offline (by ICC) (EMV 4.4)',
    0x0d: 'Iris biometric verified online (EMV 4.4)',
    0x0e: 'Voice biometric verified offline (by ICC) (EMV 4.4)',
    0x0f: 'Voice biometric verified online (EMV 4.4)',
    0x1e: 'Signature (paper)',
    0x1f: 'No CVM required',
  };
  if (named[c]) return named[c]!;
  if (c >= 0x20 && c <= 0x2f) return `CVM ${h2(c)}: reserved for use by the individual payment system (meaning depends on the scheme)`;
  if (c >= 0x30 && c <= 0x3e) return `CVM ${h2(c)}: reserved for use by the issuer`;
  if (c === 0x3f) return 'CVM 3F: not available for use in a CV Rule';
  return `CVM ${h2(c)}: RFU`;
}

/** CVM condition codes (CV Rule byte 2), EMV 4.4 Book 3 Annex C3, Table 44. */
export function cvmCondition(code: number): string {
  const named: Record<number, string> = {
    0x00: 'always',
    0x01: 'if unattended cash',
    0x02: 'if not unattended cash and not manual cash and not purchase with cashback',
    0x03: 'if the terminal supports the CVM',
    0x04: 'if manual cash',
    0x05: 'if purchase with cashback',
    0x06: 'if the transaction is in the application currency and under X',
    0x07: 'if the transaction is in the application currency and over X',
    0x08: 'if the transaction is in the application currency and under Y',
    0x09: 'if the transaction is in the application currency and over Y',
  };
  if (named[code]) return named[code]!;
  if (code >= 0x80) return `condition ${h2(code)}: reserved for use by the individual payment system`;
  return `condition ${h2(code)}: RFU`;
}

function u32(b: Uint8Array, at: number): number {
  return ((b[at]! << 24) >>> 0) + (b[at + 1]! << 16) + (b[at + 2]! << 8) + b[at + 3]!;
}

/**
 * CVM List (8E), EMV 4.4 Book 3 §10.5 and Annex C3: Amount X (4 bytes,
 * binary), Amount Y (4 bytes, binary), then CV Rules of 2 bytes each. Amounts
 * are in the Application Currency Code (9F42) minor units. Rule byte 1: b8
 * RFU, b7 = 1 "apply the succeeding CV Rule if this CVM is unsuccessful",
 * b6–b1 CVM code. Rule byte 2: condition code.
 */
export function decodeCvmList(value: Uint8Array | string): FieldDecode & { amountX?: number; amountY?: number } {
  const b = toBytes(value);
  const out: FieldDecode & { amountX?: number; amountY?: number } = { details: [], problems: [] };
  if (b.length < 8) { out.problems.push(`CVM List is ${b.length} bytes; it needs at least Amount X and Amount Y (8 bytes) (Book 3 §10.5)`); return out; }
  if ((b.length - 8) % 2 !== 0) out.problems.push(`CVM List has ${b.length - 8} bytes of rules, not a whole number of 2-byte CV Rules`);
  out.amountX = u32(b, 0);
  out.amountY = u32(b, 4);
  out.details.push(`Amount X: ${out.amountX} (minor units of the application currency, 9F42)`);
  out.details.push(`Amount Y: ${out.amountY} (minor units of the application currency, 9F42)`);
  const rules = Math.floor((b.length - 8) / 2);
  for (let r = 0; r < rules; r++) {
    const m = b[8 + 2 * r]!, c = b[9 + 2 * r]!;
    const next = m & 0x40 ? 'if unsuccessful, apply the next rule' : 'if unsuccessful, cardholder verification fails';
    out.details.push(`Rule ${r + 1} (${h2(m)}${h2(c)}): ${cvmMethod(m)}; ${cvmCondition(c)}; ${next}`);
    if (m & 0x80) out.problems.push(`Rule ${r + 1}: byte 1 bit 8 is set; it is RFU`);
    if ((m & 0x3f) === 0x3f) out.problems.push(`Rule ${r + 1}: CVM code 3F is not allowed in a CV Rule`);
  }
  out.summary = rules ? `${rules} CV Rule${rules === 1 ? '' : 's'}, X = ${out.amountX}, Y = ${out.amountY}` : 'No CV Rules (amounts only)';
  return out;
}

/**
 * CVM Results (9F34), EMV 4.4 Book 4 Annex A4, Table 33: byte 1 CVM
 * performed (the CVM code of the rule as in the CVM List, or 3F when no CVM
 * was performed), byte 2 CVM condition, byte 3 result: 00 unknown, 01 failed,
 * 02 successful.
 */
export function decodeCvmResults(value: Uint8Array | string): FieldDecode {
  const b = toBytes(value);
  const out: FieldDecode = { details: [], problems: [] };
  if (b.length !== 3) { out.problems.push(`CVM Results are 3 bytes; got ${b.length}`); return out; }
  const [m, c, r] = [b[0]!, b[1]!, b[2]!];
  const method = (m & 0x3f) === 0x3f ? 'No CVM performed' : cvmMethod(m);
  const result = r === 0 ? 'unknown (for example online PIN: the issuer decides)' : r === 1 ? 'failed' : r === 2 ? 'successful' : `RFU (${h2(r)})`;
  out.details.push(`CVM performed (${h2(m)}): ${method}${m & 0x40 ? ' (rule had "apply the next rule if unsuccessful" set)' : ''}`);
  out.details.push(`Condition (${h2(c)}): ${cvmCondition(c)}`);
  out.details.push(`Result (${h2(r)}): ${result}`);
  if (r > 2) out.problems.push(`CVM result ${h2(r)} is not 00, 01 or 02`);
  out.summary = `${method}, result ${result.split(' (')[0]}`;
  return out;
}

// ---------------------------------------------------------------- bitmaps

export interface BitDef {
  /** 1-based byte within the value. */
  byte: number;
  /** Bit number 8 (MSB) .. 1 (LSB). */
  bit: number;
  meaning: string;
}

/** A multi-bit field inside one byte whose value is an enumeration. */
export interface EnumDef {
  /** 1-based byte within the value. */
  byte: number;
  /** Bit mask of the field within that byte, e.g. 0xC0 for b8-b7. */
  mask: number;
  /** Field name, e.g. "Cryptogram type". */
  label: string;
  /** Field value (after shifting down to bit 1) -> meaning. */
  values: Record<number, string>;
  /** Meaning for values not listed. */
  other?: string;
}

/** Declarative description of a bitmap value. */
export interface BitMap {
  bits?: BitDef[];
  enums?: EnumDef[];
}

export interface BitmapEntry { label: string; set: boolean }

/**
 * Expand a bitmap value: enumerated fields first, then every named bit (set
 * or not), then any set bit the map does not name, so no set bit is dropped.
 * Labels read `b<byte> bit<bit>: <meaning>` and `b<byte> <field>: <value>`.
 */
export function decodeBits(value: Uint8Array | string, map: BitMap): BitmapEntry[] {
  const bytes = toBytes(value);
  const bitmap: BitmapEntry[] = [];
  const covered = new Set<string>();
  for (const ed of map.enums ?? []) {
    for (let bit = 1; bit <= 8; bit++) if (ed.mask & (1 << (bit - 1))) covered.add(`${ed.byte}.${bit}`);
    if (ed.byte > bytes.length) continue;
    let shift = 0;
    while (!((ed.mask >> shift) & 1)) shift++;
    const v = (bytes[ed.byte - 1]! & ed.mask) >> shift;
    bitmap.push({ label: `b${ed.byte} ${ed.label}: ${ed.values[v] ?? ed.other ?? 'unknown'}`, set: true });
  }
  for (const bd of map.bits ?? []) {
    covered.add(`${bd.byte}.${bd.bit}`);
    if (bd.byte > bytes.length) continue;
    const set = (bytes[bd.byte - 1]! & (1 << (bd.bit - 1))) !== 0;
    bitmap.push({ label: `b${bd.byte} bit${bd.bit}: ${bd.meaning}`, set });
  }
  for (let byte = 1; byte <= bytes.length; byte++) {
    for (let bit = 8; bit >= 1; bit--) {
      if (covered.has(`${byte}.${bit}`)) continue;
      if (bytes[byte - 1]! & (1 << (bit - 1))) {
        bitmap.push({ label: `b${byte} bit${bit}: set, but not named in this dictionary (RFU, proprietary or kernel-specific)`, set: true });
      }
    }
  }
  return bitmap;
}

const CONTACTLESS_RESERVED = 'Reserved for the EMV Contactless Specifications (kernel-dependent)';

/** Application Interchange Profile (82), EMV 4.4 Book 3 Annex C1. Bits reserved for the contactless kernels are labelled as such. */
export const AIP_BITS: BitDef[] = [
  { byte: 1, bit: 8, meaning: 'XDA supported' },
  { byte: 1, bit: 7, meaning: 'SDA supported' },
  { byte: 1, bit: 6, meaning: 'DDA supported' },
  { byte: 1, bit: 5, meaning: 'Cardholder verification is supported' },
  { byte: 1, bit: 4, meaning: 'Terminal risk management is to be performed' },
  { byte: 1, bit: 3, meaning: 'Issuer authentication is supported' },
  { byte: 1, bit: 2, meaning: CONTACTLESS_RESERVED },
  { byte: 1, bit: 1, meaning: 'CDA supported' },
  { byte: 2, bit: 8, meaning: CONTACTLESS_RESERVED },
  { byte: 2, bit: 7, meaning: CONTACTLESS_RESERVED },
  { byte: 2, bit: 6, meaning: CONTACTLESS_RESERVED },
  { byte: 2, bit: 1, meaning: CONTACTLESS_RESERVED },
];

/** Application Usage Control (9F07), EMV 4.4 Book 3 Annex C2. */
export const AUC_BITS: BitDef[] = [
  { byte: 1, bit: 8, meaning: 'Valid for domestic cash transactions' },
  { byte: 1, bit: 7, meaning: 'Valid for international cash transactions' },
  { byte: 1, bit: 6, meaning: 'Valid for domestic goods' },
  { byte: 1, bit: 5, meaning: 'Valid for international goods' },
  { byte: 1, bit: 4, meaning: 'Valid for domestic services' },
  { byte: 1, bit: 3, meaning: 'Valid for international services' },
  { byte: 1, bit: 2, meaning: 'Valid at ATMs' },
  { byte: 1, bit: 1, meaning: 'Valid at terminals other than ATMs' },
  { byte: 2, bit: 8, meaning: 'Domestic cashback allowed' },
  { byte: 2, bit: 7, meaning: 'International cashback allowed' },
];

/** Terminal Verification Results (95), EMV 4.4 Book 3 Annex C5. */
export const TVR_BITS: BitDef[] = [
  { byte: 1, bit: 8, meaning: 'Offline data authentication was not performed' },
  { byte: 1, bit: 7, meaning: 'SDA failed' },
  { byte: 1, bit: 6, meaning: 'ICC data missing' },
  { byte: 1, bit: 5, meaning: 'Card on terminal exception file' },
  { byte: 1, bit: 4, meaning: 'DDA failed' },
  { byte: 1, bit: 3, meaning: 'CDA failed' },
  { byte: 1, bit: 2, meaning: 'SDA selected' },
  { byte: 1, bit: 1, meaning: 'XDA selected' },
  { byte: 2, bit: 8, meaning: 'ICC and terminal have different application versions' },
  { byte: 2, bit: 7, meaning: 'Expired application' },
  { byte: 2, bit: 6, meaning: 'Application not yet effective' },
  { byte: 2, bit: 5, meaning: 'Requested service not allowed for card product' },
  { byte: 2, bit: 4, meaning: 'New card' },
  { byte: 2, bit: 2, meaning: 'Biometric performed and successful' },
  { byte: 2, bit: 1, meaning: 'Biometric template format not supported' },
  { byte: 3, bit: 8, meaning: 'Cardholder verification was not successful' },
  { byte: 3, bit: 7, meaning: 'Unrecognised CVM' },
  { byte: 3, bit: 6, meaning: 'PIN Try Limit exceeded' },
  { byte: 3, bit: 5, meaning: 'PIN entry required but no PIN pad present or not working' },
  { byte: 3, bit: 4, meaning: 'PIN entry required, PIN pad present, but PIN was not entered' },
  { byte: 3, bit: 3, meaning: 'Online CVM captured (called Online PIN entered before EMV 4.4)' },
  { byte: 3, bit: 2, meaning: 'Biometric required but Biometric capture device not working' },
  { byte: 3, bit: 1, meaning: 'Biometric required, Biometric capture device present, but Biometric Subtype entry was bypassed' },
  { byte: 4, bit: 8, meaning: 'Transaction exceeds floor limit' },
  { byte: 4, bit: 7, meaning: 'Lower consecutive offline limit exceeded' },
  { byte: 4, bit: 6, meaning: 'Upper consecutive offline limit exceeded' },
  { byte: 4, bit: 5, meaning: 'Transaction selected randomly for online processing' },
  { byte: 4, bit: 4, meaning: 'Merchant forced transaction online' },
  { byte: 4, bit: 3, meaning: 'Biometric Try Limit exceeded' },
  { byte: 4, bit: 2, meaning: 'A selected Biometric Type not supported' },
  { byte: 4, bit: 1, meaning: 'XDA signature verification failed' },
  { byte: 5, bit: 8, meaning: 'Default TDOL used' },
  { byte: 5, bit: 7, meaning: 'Issuer authentication failed' },
  { byte: 5, bit: 6, meaning: 'Script processing failed before final GENERATE AC' },
  { byte: 5, bit: 5, meaning: 'Script processing failed after final GENERATE AC' },
  { byte: 5, bit: 4, meaning: CONTACTLESS_RESERVED },
  { byte: 5, bit: 3, meaning: 'CA ECC key missing' },
  { byte: 5, bit: 2, meaning: 'ECC key recovery failed' },
  { byte: 5, bit: 1, meaning: CONTACTLESS_RESERVED },
];

/** Transaction Status Information (9B), EMV 4.4 Book 3 Annex C6. */
export const TSI_BITS: BitDef[] = [
  { byte: 1, bit: 8, meaning: 'Offline data authentication was performed' },
  { byte: 1, bit: 7, meaning: 'Cardholder verification was performed' },
  { byte: 1, bit: 6, meaning: 'Card risk management was performed' },
  { byte: 1, bit: 5, meaning: 'Issuer authentication was performed' },
  { byte: 1, bit: 4, meaning: 'Terminal risk management was performed' },
  { byte: 1, bit: 3, meaning: 'Script processing was performed' },
];

/** Cryptogram Information Data (9F27), EMV 4.4 Book 3, Table 15 (GENERATE AC response). */
export const CID_MAP: Required<BitMap> = {
  enums: [
    { byte: 1, mask: 0xc0, label: 'Cryptogram type (b8-b7)', values: { 0: 'AAC', 1: 'TC', 2: 'ARQC', 3: 'RFU' } },
    { byte: 1, mask: 0x07, label: 'Reason/advice code (b3-b1)', values: { 0: 'No information given', 1: 'Service not allowed', 2: 'PIN Try Limit exceeded', 3: 'Issuer authentication failed' }, other: 'RFU' },
  ],
  bits: [
    { byte: 1, bit: 6, meaning: 'Payment System-specific cryptogram (b6)' },
    { byte: 1, bit: 5, meaning: 'Payment System-specific cryptogram (b5)' },
    { byte: 1, bit: 4, meaning: 'Advice required' },
  ],
};

/** Terminal Capabilities (9F33), EMV 4.4 Book 4 Annex A2, Tables 25–27. Byte 2 bits 3, 2, 1 and byte 3 bit 3 are new in EMV 4.4 (RFU before). */
export const TERMINAL_CAPABILITIES_BITS: BitDef[] = [
  { byte: 1, bit: 8, meaning: 'Card data input: manual key entry' },
  { byte: 1, bit: 7, meaning: 'Card data input: magnetic stripe' },
  { byte: 1, bit: 6, meaning: 'Card data input: IC with contacts' },
  { byte: 2, bit: 8, meaning: 'CVM: plaintext PIN for ICC verification' },
  { byte: 2, bit: 7, meaning: 'CVM: enciphered PIN for online verification' },
  { byte: 2, bit: 6, meaning: 'CVM: signature (paper)' },
  { byte: 2, bit: 5, meaning: 'CVM: enciphered PIN for offline verification (RSA; before EMV 4.4 simply "enciphered PIN for offline verification")' },
  { byte: 2, bit: 4, meaning: 'CVM: no CVM required' },
  { byte: 2, bit: 3, meaning: 'CVM: online biometric (EMV 4.4)' },
  { byte: 2, bit: 2, meaning: 'CVM: offline biometric (EMV 4.4)' },
  { byte: 2, bit: 1, meaning: 'CVM: enciphered PIN for offline verification, ECC (EMV 4.4)' },
  { byte: 3, bit: 8, meaning: 'Security: SDA' },
  { byte: 3, bit: 7, meaning: 'Security: DDA' },
  { byte: 3, bit: 6, meaning: 'Security: card capture' },
  { byte: 3, bit: 4, meaning: 'Security: CDA' },
  { byte: 3, bit: 3, meaning: 'Security: XDA (EMV 4.4)' },
];

/** Additional Terminal Capabilities (9F40), EMV 4.4 Book 4 Annex A3, Tables 28–32. */
export const ADDITIONAL_TERMINAL_CAPABILITIES_BITS: BitDef[] = [
  { byte: 1, bit: 8, meaning: 'Transaction type: cash' },
  { byte: 1, bit: 7, meaning: 'Transaction type: goods' },
  { byte: 1, bit: 6, meaning: 'Transaction type: services' },
  { byte: 1, bit: 5, meaning: 'Transaction type: cashback' },
  { byte: 1, bit: 4, meaning: 'Transaction type: inquiry' },
  { byte: 1, bit: 3, meaning: 'Transaction type: transfer' },
  { byte: 1, bit: 2, meaning: 'Transaction type: payment' },
  { byte: 1, bit: 1, meaning: 'Transaction type: administrative' },
  { byte: 2, bit: 8, meaning: 'Transaction type: cash deposit' },
  { byte: 3, bit: 8, meaning: 'Data input: numeric keys' },
  { byte: 3, bit: 7, meaning: 'Data input: alphabetic and special characters keys' },
  { byte: 3, bit: 6, meaning: 'Data input: command keys' },
  { byte: 3, bit: 5, meaning: 'Data input: function keys' },
  { byte: 4, bit: 8, meaning: 'Data output: print or electronic, attendant' },
  { byte: 4, bit: 7, meaning: 'Data output: print or electronic, cardholder' },
  { byte: 4, bit: 6, meaning: 'Data output: display, attendant' },
  { byte: 4, bit: 5, meaning: 'Data output: display, cardholder' },
  { byte: 4, bit: 2, meaning: 'Code table 10' },
  { byte: 4, bit: 1, meaning: 'Code table 9' },
  { byte: 5, bit: 8, meaning: 'Code table 8' },
  { byte: 5, bit: 7, meaning: 'Code table 7' },
  { byte: 5, bit: 6, meaning: 'Code table 6' },
  { byte: 5, bit: 5, meaning: 'Code table 5' },
  { byte: 5, bit: 4, meaning: 'Code table 4' },
  { byte: 5, bit: 3, meaning: 'Code table 3' },
  { byte: 5, bit: 2, meaning: 'Code table 2' },
  { byte: 5, bit: 1, meaning: 'Code table 1' },
];

/** AIP (82): every named bit with its state, plus set bits that are not named. */
export const decodeAip = (value: Uint8Array | string): BitmapEntry[] => decodeBits(value, { bits: AIP_BITS });
/** AUC (9F07). */
export const decodeAuc = (value: Uint8Array | string): BitmapEntry[] => decodeBits(value, { bits: AUC_BITS });
/** TVR (95). */
export const decodeTvr = (value: Uint8Array | string): BitmapEntry[] => decodeBits(value, { bits: TVR_BITS });
/** TSI (9B). */
export const decodeTsi = (value: Uint8Array | string): BitmapEntry[] => decodeBits(value, { bits: TSI_BITS });
/** CID (9F27). */
export const decodeCid = (value: Uint8Array | string): BitmapEntry[] => decodeBits(value, CID_MAP);
/** Terminal Capabilities (9F33). */
export const decodeTerminalCapabilities = (value: Uint8Array | string): BitmapEntry[] => decodeBits(value, { bits: TERMINAL_CAPABILITIES_BITS });
/** Additional Terminal Capabilities (9F40). */
export const decodeAdditionalTerminalCapabilities = (value: Uint8Array | string): BitmapEntry[] => decodeBits(value, { bits: ADDITIONAL_TERMINAL_CAPABILITIES_BITS });
