/**
 * ISO 8583:1987 message decoder and compare, for a declared dialect.
 *
 * ISO 8583 fixes the field numbers and meanings, not one wire format: every
 * network and host chooses how the MTI, numbers and lengths are encoded. The
 * decoder therefore works only in a dialect the user selects, and reports the
 * byte offset of anything that does not fit it; it never tries another
 * encoding on its own.
 *
 * Dialects (iso8583-fields.ts):
 *  - 'ascii': the encoding of the transaction walkthrough. MTI as 4 ASCII
 *    digits, binary bitmaps, numeric and text fields as ASCII, variable fields
 *    with a 2- or 3-digit ASCII length (counting characters, or bytes for
 *    binary fields), DE 52 / DE 64 / DE 128 and DE 55 as bytes.
 *  - 'asciihex': the same, with each bitmap written as 16 ASCII hex characters.
 *  - 'bcd': the common "ISO 8583:1987 binary" layout. MTI as 2 BCD bytes,
 *    binary bitmaps, numeric fields as packed BCD (an odd number of digits
 *    gets a leading 0 nibble in fixed fields, a trailing 0 or F nibble in
 *    variable fields), track 2/3 as BCD with D for the separator, lengths as
 *    BCD (LL = 1 byte, LLL = 2 bytes 0LLL; counting digits for numeric and
 *    track fields, characters for text, bytes for binary), text as ASCII.
 *
 * Field definitions: FIELD_DEFS in iso8583-fields.ts, shared with the builder.
 * DE 1 is the secondary bitmap; DE 65 (a further bitmap) is not supported and
 * is reported as such.
 */
import { FIELD_DEFS, dialectOf, describeMti, explainValue, type DialectId, type HeaderId, type FieldDef } from './iso8583-fields';
import { bytesToHex, hexToBytes } from './hex';
import { parseTlv, type TlvNode, type TlvResult } from './tlv';

// ---------------------------------------------------------------- decoding

export type Sensitive = 'pan' | 'track' | 'text';
export interface DecodedField {
  de: number;
  name: string;
  type: string;
  /** offset of the field (its length prefix, if any) in the input bytes. */
  offset: number;
  /** total bytes of the field on the wire. */
  size: number;
  /** length prefix bytes, hex ('' for fixed fields). */
  prefixHex: string;
  /** the field content bytes, hex. */
  contentHex: string;
  /** decoded value: digits, text, or hex for binary fields. */
  value: string;
  explain?: string;
  tlv?: TlvResult;
  sensitive?: Sensitive;
  notes: string[];
}

export interface IsoDecoded {
  dialect: DialectId;
  /** input bytes, hex. */
  hex: string;
  header?: { hex: string; value: number };
  mti?: { value: string; hex: string; text: string };
  bitmaps?: { primary: string; secondary?: string };
  bits: number[];
  fields: DecodedField[];
  error?: { offset: number; message: string; de?: number };
  notes: string[];
}

class DecodeError extends Error {
  constructor(public offset: number, message: string, public de?: number) { super(message); }
}

const SENSITIVE: Record<number, Sensitive> = { 2: 'pan', 34: 'pan', 35: 'track', 36: 'track', 45: 'text' };

class Reader {
  pos = 0;
  constructor(readonly bytes: Uint8Array, private de?: number) {}
  take(count: number, what: string): Uint8Array {
    if (this.pos + count > this.bytes.length) {
      throw new DecodeError(this.pos, `${what}: needs ${count} byte${count === 1 ? '' : 's'}, only ${this.bytes.length - this.pos} left`, this.de);
    }
    const out = this.bytes.slice(this.pos, this.pos + count);
    this.pos += count;
    return out;
  }
  setDe(de?: number) { this.de = de; }
  get left() { return this.bytes.length - this.pos; }
}

function asciiDigits(bytes: Uint8Array, at: number, what: string, de?: number): string {
  let s = '';
  bytes.forEach((c, k) => {
    if (c < 0x30 || c > 0x39) throw new DecodeError(at + k, `${what}: byte ${bytesToHex([c])} is not an ASCII digit`, de);
    s += String.fromCharCode(c);
  });
  return s;
}

/** Packed BCD to digits. `pad`: where the extra nibble of an odd count sits. */
function bcdDigits(bytes: Uint8Array, digits: number, at: number, what: string, pad: 'left' | 'right', de?: number, track = false): string {
  const nib: number[] = [];
  for (const x of bytes) nib.push(x >> 4, x & 0x0f);
  let ds = nib;
  if (digits % 2 === 1) {
    if (pad === 'left') {
      if (nib[0] !== 0) throw new DecodeError(at, `${what}: odd digit count ${digits}, the leading pad nibble must be 0, found ${nib[0]!.toString(16).toUpperCase()}`, de);
      ds = nib.slice(1);
    } else {
      const last = nib[nib.length - 1]!;
      if (last !== 0 && last !== 0xf) throw new DecodeError(at + bytes.length - 1, `${what}: odd digit count ${digits}, the trailing pad nibble must be 0 or F, found ${last.toString(16).toUpperCase()}`, de);
      ds = nib.slice(0, -1);
    }
  }
  let s = '';
  ds.forEach((d, k) => {
    const off = at + Math.floor((k + (digits % 2 === 1 && pad === 'left' ? 1 : 0)) / 2);
    if (d <= 9) s += String(d);
    else if (track && d === 0xd) s += '=';
    else throw new DecodeError(off, `${what}: nibble ${d.toString(16).toUpperCase()} is not a ${track ? 'track 2 character (0–9 or D)' : 'BCD digit'}`, de);
  });
  return s;
}

function text(bytes: Uint8Array, at: number, what: string, de?: number): string {
  let s = '';
  bytes.forEach((c, k) => {
    if (c < 0x20 || c > 0x7e) throw new DecodeError(at + k, `${what}: byte ${bytesToHex([c])} is not printable ASCII`, de);
    s += String.fromCharCode(c);
  });
  return s;
}

function readNumeric(r: Reader, dialect: DialectId, digits: number, what: string, pad: 'left' | 'right', de?: number, track = false): string {
  const at = r.pos;
  if (dialectOf(dialect).numbers === 'ascii') {
    const raw = r.take(digits, what);
    if (!track) return asciiDigits(raw, at, what, de);
    let s = '';
    raw.forEach((c, k) => {
      const ch = String.fromCharCode(c);
      if (/[0-9=D]/.test(ch)) s += ch === 'D' ? '=' : ch; // D and = are both used for the separator; shown as =
      else throw new DecodeError(at + k, `${what}: byte ${bytesToHex([c])} is not a track 2 character (0–9, = or D)`, de);
    });
    return s;
  }
  return bcdDigits(r.take(Math.ceil(digits / 2), what), digits, at, what, pad, de, track);
}

function readLength(r: Reader, dialect: DialectId, lenDigits: 2 | 3, de: number): number {
  const at = r.pos;
  const what = `DE ${de} length (${lenDigits === 2 ? 'LL' : 'LLL'})`;
  if (dialectOf(dialect).numbers === 'ascii') return Number(asciiDigits(r.take(lenDigits, what), at, what, de));
  return Number(bcdDigits(r.take(lenDigits === 2 ? 1 : 2, what), lenDigits === 2 ? 2 : 4, at, what, 'left', de));
}

function decodeField(r: Reader, dialect: DialectId, de: number, def: FieldDef): DecodedField {
  const offset = r.pos;
  const f = def.fmt;
  const label = `DE ${de} (${def.name})`;
  let prefixEnd = offset;
  let value: string;
  const notes: string[] = [];
  switch (f.kind) {
    case 'n':
      value = readNumeric(r, dialect, f.len, label, 'left', de);
      break;
    case 'xn': {
      const at = r.pos;
      const sign = text(r.take(1, label), at, label, de);
      if (sign !== 'C' && sign !== 'D') throw new DecodeError(at, `${label}: the first character must be C (credit) or D (debit), found "${sign}"`, de);
      value = sign + readNumeric(r, dialect, f.len, label, 'left', de);
      break;
    }
    case 'text': {
      const at = r.pos;
      value = text(r.take(f.len, label), at, label, de);
      break;
    }
    case 'b':
      value = bytesToHex(r.take(f.len, label));
      break;
    case 'var': {
      const len = readLength(r, dialect, f.lenDigits, de);
      prefixEnd = r.pos;
      if (len > f.max) throw new DecodeError(offset, `${label}: length ${len} is more than the maximum ${f.max} for this field`, de);
      const at = r.pos;
      if (f.content === 'n' || f.content === 'z') value = readNumeric(r, dialect, len, label, 'right', de, f.content === 'z');
      else if (f.content === 'text') value = text(r.take(len, label), at, label, de);
      else value = bytesToHex(r.take(len, label));
      if (len === 0) notes.push('Empty (length 0).');
      break;
    }
  }
  const all = r.bytes;
  const out: DecodedField = {
    de, name: def.name, type: def.type, offset, size: r.pos - offset,
    prefixHex: bytesToHex(all.slice(offset, prefixEnd)), contentHex: bytesToHex(all.slice(prefixEnd, r.pos)),
    value, notes, sensitive: SENSITIVE[de],
  };
  const ex = explainValue(de, value);
  if (ex) out.explain = ex;
  if (de === 55 && value) {
    out.tlv = parseTlv(value);
    if (out.tlv.error) notes.push(`The chip data does not parse completely as BER-TLV: ${out.tlv.error}${out.tlv.errorOffset !== undefined ? ` (byte ${out.tlv.errorOffset} of DE 55)` : ''}.`);
  }
  return out;
}

/** An 8-byte bitmap: 8 binary bytes, or 16 ASCII hex characters in a hex-bitmap dialect. */
function readBitmap(r: Reader, hex: boolean, what: string): Uint8Array {
  if (!hex) return r.take(8, what);
  const at = r.pos;
  const raw = r.take(16, what);
  let s = '';
  raw.forEach((c, k) => {
    const ch = String.fromCharCode(c);
    if (!/[0-9A-Fa-f]/.test(ch)) throw new DecodeError(at + k, `${what}: byte ${bytesToHex([c])} is not an ASCII hex character`);
    s += ch;
  });
  return hexToBytes(s);
}

/** Decode a message (hex) in the declared dialect. Stops at the first error and returns what was decoded. */
export function decodeIso(input: string, dialect: DialectId, header: HeaderId = 'none'): IsoDecoded {
  const res: IsoDecoded = { dialect, hex: '', bits: [], fields: [], notes: [] };
  let bytes: Uint8Array;
  try { bytes = hexToBytes(input); } catch (e) { res.error = { offset: 0, message: (e as Error).message }; return res; }
  res.hex = bytesToHex(bytes);
  if (!bytes.length) { res.error = { offset: 0, message: 'No message entered.' }; return res; }
  const r = new Reader(bytes);
  try {
    if (header !== 'none') {
      const hb = r.take(header === 'bin2' ? 2 : 4, 'Length header');
      const value = header === 'bin2' ? (hb[0]! << 8) | hb[1]! : Number(asciiDigits(hb, 0, 'Length header'));
      res.header = { hex: bytesToHex(hb), value };
      if (value !== bytes.length - hb.length) throw new DecodeError(0, `Length header says ${value} bytes, but ${bytes.length - hb.length} bytes follow it`);
    }
    const mtiAt = r.pos;
    const mti = dialectOf(dialect).numbers === 'ascii'
      ? asciiDigits(r.take(4, 'MTI'), mtiAt, 'MTI')
      : bcdDigits(r.take(2, 'MTI'), 4, mtiAt, 'MTI', 'left');
    res.mti = { value: mti, hex: bytesToHex(bytes.slice(mtiAt, r.pos)), text: describeMti(mti) };
    if (mti[0] !== '0') res.notes.push(`The MTI version digit is ${mti[0]}, not 0 (1987); the fields are still read with the 1987 layout.`);

    const hexBitmap = dialectOf(dialect).bitmap === 'hex';
    const primary = readBitmap(r, hexBitmap, 'Primary bitmap');
    let bitmap = Array.from(primary);
    res.bitmaps = { primary: bytesToHex(primary) };
    if (primary[0]! & 0x80) {
      const secondary = readBitmap(r, hexBitmap, 'Secondary bitmap (DE 1)');
      res.bitmaps.secondary = bytesToHex(secondary);
      bitmap = bitmap.concat(Array.from(secondary));
    }
    for (let i = 1; i < bitmap.length * 8; i++) if (bitmap[i >> 3]! & (0x80 >> (i & 7))) res.bits.push(i + 1);
    if (!res.bits.length) res.notes.push('The bitmap has no data elements set.');

    for (const de of res.bits) {
      r.setDe(de);
      const def = FIELD_DEFS[de];
      if (!def) throw new DecodeError(r.pos, de === 65 ? 'DE 65 is set: a further bitmap, which this decoder does not support' : `DE ${de} is not defined for this dialect`, de);
      res.fields.push(decodeField(r, dialect, de, def));
    }
    r.setDe(undefined);
    if (r.left) throw new DecodeError(r.pos, `${r.left} byte${r.left === 1 ? '' : 's'} left after the last field (DE ${res.bits[res.bits.length - 1] ?? '-'}): the bitmap and the data do not agree, or the dialect is not this one`);
  } catch (e) {
    if (e instanceof DecodeError) res.error = { offset: e.offset, message: e.message, de: e.de };
    else throw e;
  }
  return res;
}

// ---------------------------------------------------------------- masking

/** First 6 and last 4 digits shown. */
export function maskPan(pan: string): string {
  if (pan.length <= 10) return '*'.repeat(Math.max(0, pan.length - 4)) + pan.slice(-4);
  return pan.slice(0, 6) + '*'.repeat(pan.length - 10) + pan.slice(-4);
}

/** Track 2: PAN masked, expiry and service code shown, discretionary data hidden. */
export function maskTrack2(track: string): string {
  const i = track.indexOf('=');
  if (i < 0) return '*'.repeat(track.length);
  const rest = track.slice(i + 1);
  return maskPan(track.slice(0, i)) + '=' + rest.slice(0, 7) + '*'.repeat(Math.max(0, rest.length - 7));
}

export function maskValue(f: DecodedField): string {
  if (f.sensitive === 'pan') return maskPan(f.value);
  if (f.sensitive === 'track') return maskTrack2(f.value);
  if (f.sensitive === 'text') return '*'.repeat(f.value.length);
  return f.value;
}

/** Tags inside DE 55 whose values are masked by default. */
export const SENSITIVE_TAGS = new Set(['5A', '57', '56', '5F20', '9F1F', '9F20', '9F6B']);


/** The TLV nodes, flattened (primitive data objects only), with their value offsets. */
export function flattenTlv(nodes: TlvNode[], out: TlvNode[] = []): TlvNode[] {
  for (const nd of nodes) {
    if (nd.children) flattenTlv(nd.children, out);
    else out.push(nd);
  }
  return out;
}

// ---------------------------------------------------------------- compare

export type CompareStatus = 'same' | 'diff' | 'a-only' | 'b-only';
export interface CompareRow { key: string; de: number; tag?: string; name: string; status: CompareStatus; a?: string; b?: string; aField?: DecodedField; bField?: DecodedField }
export interface IsoCompare {
  mti: { a?: string; b?: string; note?: string };
  rows: CompareRow[];
  /** rows for the tags inside DE 55, when both messages carry DE 55. */
  tlvRows: CompareRow[];
  counts: Record<CompareStatus, number>;
}

const status = (a?: string, b?: string): CompareStatus => a === undefined ? 'b-only' : b === undefined ? 'a-only' : a === b ? 'same' : 'diff';

/** Compare two decoded messages by data element (decoded values, so two dialects can be compared). */
export function compareIso(a: IsoDecoded, b: IsoDecoded): IsoCompare {
  const am = a.mti?.value, bm = b.mti?.value;
  let note: string | undefined;
  if (am && bm && am !== bm) {
    if (am.slice(0, 2) === bm.slice(0, 2) && am[3] === bm[3] && Number(bm[2]) === Number(am[2]) + 1) note = `${bm} is the response MTI for ${am}`;
    else if (am.slice(0, 2) === bm.slice(0, 2) && am[3] === bm[3] && Number(am[2]) === Number(bm[2]) + 1) note = `${am} is the response MTI for ${bm}`;
  }
  const des = [...new Set([...a.fields.map((f) => f.de), ...b.fields.map((f) => f.de)])].sort((x, y) => x - y);
  const counts: Record<CompareStatus, number> = { same: 0, diff: 0, 'a-only': 0, 'b-only': 0 };
  const rows: CompareRow[] = des.map((de) => {
    const fa = a.fields.find((f) => f.de === de), fb = b.fields.find((f) => f.de === de);
    const s = status(fa?.value, fb?.value);
    counts[s]++;
    return { key: `de${de}`, de, name: (fa ?? fb)!.name, status: s, a: fa?.value, b: fb?.value, aField: fa, bField: fb };
  });
  const tlvRows: CompareRow[] = [];
  const ta = a.fields.find((f) => f.de === 55)?.tlv, tb = b.fields.find((f) => f.de === 55)?.tlv;
  if (ta && tb) {
    const la = flattenTlv(ta.nodes), lb = flattenTlv(tb.nodes);
    const tags = [...new Set([...la.map((x) => x.tag), ...lb.map((x) => x.tag)])];
    for (const tag of tags) {
      const xa = la.find((x) => x.tag === tag), xb = lb.find((x) => x.tag === tag);
      tlvRows.push({ key: `tlv${tag}`, de: 55, tag, name: (xa ?? xb)!.name, status: status(xa?.valueHex, xb?.valueHex), a: xa?.valueHex, b: xb?.valueHex });
    }
  }
  return { mti: { a: am, b: bm, note }, rows, tlvRows, counts };
}

// ---------------------------------------------------------------- samples

/** 0100 authorisation request in the walkthrough dialect (test card data). */
export const ISO_SAMPLE_REQUEST = '303130307224068020C09200313634373631373339303031303130303130303030303030303030303030303032353530313133303134333031353030303132333238313230353130303130303337343736313733393030313031303031303D32383132323031313233343536373830303030305445524D303030314D45524348414E54303030303030313938361A2B3C4D5E6F70813039319F26088E19ED4B98AE5A419F2701809F100706011203A000009F37049BADBCAB9F36020027950500000400009A032611309C01009F02060000000025505F2A020986820239009F1A0200769F3303E0F0C85A084761739001010010';
/** 0110 response to it. */
export const ISO_SAMPLE_RESPONSE = '30313130722000000E8082003136343736313733393030313031303031303030303030303030303030303030323535303131333031343330313630303031323336333334313430303031323341314232433330305445524D30303031393836303136910A3D6E8A01B2C3D4E500008A023030';
