/**
 * ISO 8583:1987 message builder: the decoder's dialects in the other direction.
 *
 * Field definitions and dialects come from iso8583-fields.ts, the table the
 * decoder reads, so a message built here decodes back to the same values in
 * the same dialect (tested for every template, dialect and length header).
 *
 * Values are checked, never repaired: a numeric field needs exactly its
 * digits, a value over the maximum is reported, not cut. The one change
 * ISO 8583 itself makes is applied: fixed-length text fields are padded on the
 * right with spaces. In the BCD dialect an odd digit count gets a leading 0
 * nibble in fixed fields and a trailing pad nibble in variable fields (0 for
 * numbers, F for track data), the layout the decoder reads.
 */
import { FIELD_DEFS, dialectOf, type DialectId, type HeaderId, type FieldDef } from './iso8583-fields';
import { decodeIso } from './iso8583-decode';
import { bytesToHex } from './hex';
import { parseTlv, encodeLength } from './tlv';

/** What is wrong with a value, as a code and its numbers (the widget words it in the page language). */
export type FieldProblem =
  | { code: 'empty' }
  | { code: 'digits' }
  | { code: 'track' }
  | { code: 'sign' }
  | { code: 'printable' }
  | { code: 'hex' }
  | { code: 'exact'; len: number; got: number; unit: 'digits' | 'bytes' }
  | { code: 'max'; max: number; got: number; unit: 'digits' | 'characters' | 'bytes' }
  | { code: 'undefined' };

export type MtiProblem = 'digits' | 'version';

/** The problem in English (the walkthrough's errors and the tests). */
export function problemEn(p: FieldProblem): string {
  switch (p.code) {
    case 'empty': return 'enter a value, or remove the field';
    case 'digits': return 'digits only';
    case 'track': return 'digits and = only (D is read as =)';
    case 'sign': return 'C (credit) or D (debit), then digits';
    case 'printable': return 'printable ASCII characters only';
    case 'hex': return 'hex digits, an even number of them';
    case 'exact': return `needs exactly ${p.len} ${p.unit}, got ${p.got}`;
    case 'max': return `at most ${p.max} ${p.unit}, got ${p.got}`;
    case 'undefined': return 'not a data element of ISO 8583:1987 (2 to 128, without 65)';
  }
}

const HEX = /^[0-9A-Fa-f]*$/;
const cleanHex = (v: string) => v.replace(/\s+/g, '');
/** Track data as typed: D and d are the separator too; shown and stored as =. */
const normTrack = (v: string) => v.replace(/[Dd]/g, '=');

/** The problem with a value for a field, or null when it can be encoded. */
export function checkField(de: number, value: string): FieldProblem | null {
  const def = FIELD_DEFS[de];
  if (!def) return { code: 'undefined' };
  const f = def.fmt;
  if (value === '') return { code: 'empty' };
  switch (f.kind) {
    case 'n':
      if (!/^\d+$/.test(value)) return { code: 'digits' };
      return value.length === f.len ? null : { code: 'exact', len: f.len, got: value.length, unit: 'digits' };
    case 'xn':
      if (!/^[CD]\d*$/.test(value)) return { code: 'sign' };
      return value.length - 1 === f.len ? null : { code: 'exact', len: f.len, got: value.length - 1, unit: 'digits' };
    case 'text':
      if (!/^[\x20-\x7e]*$/.test(value)) return { code: 'printable' };
      return value.length <= f.len ? null : { code: 'max', max: f.len, got: value.length, unit: 'characters' };
    case 'b': {
      const h = cleanHex(value);
      if (!HEX.test(h) || h.length % 2) return { code: 'hex' };
      return h.length / 2 === f.len ? null : { code: 'exact', len: f.len, got: h.length / 2, unit: 'bytes' };
    }
    case 'var': {
      if (f.content === 'n' && !/^\d+$/.test(value)) return { code: 'digits' };
      if (f.content === 'z' && !/^[\d=Dd]+$/.test(value)) return { code: 'track' };
      if (f.content === 'text' && !/^[\x20-\x7e]*$/.test(value)) return { code: 'printable' };
      if (f.content === 'b') {
        const h = cleanHex(value);
        if (!HEX.test(h) || h.length % 2) return { code: 'hex' };
        return h.length / 2 <= f.max ? null : { code: 'max', max: f.max, got: h.length / 2, unit: 'bytes' };
      }
      const unit = f.content === 'text' ? 'characters' : 'digits';
      return value.length <= f.max ? null : { code: 'max', max: f.max, got: value.length, unit };
    }
  }
}

const ascii = (s: string) => bytesToHex(Array.from(s, (c) => c.charCodeAt(0)));

/** Digits (and D for the track separator) as packed BCD; `pad` is the extra nibble of an odd count and where it goes. */
function bcd(digits: string, pad: 'left0' | 'right0' | 'rightF'): string {
  const nib = digits.replace(/=/g, 'D');
  if (nib.length % 2 === 0) return nib;
  return pad === 'left0' ? '0' + nib : nib + (pad === 'rightF' ? 'F' : '0');
}

export interface WirePart {
  kind: 'header' | 'mti' | 'bitmap' | 'field';
  /** the data element (1 for the secondary bitmap, 0 for the primary). */
  de?: number;
  offset: number;
  size: number;
  /** length prefix, hex ('' for fixed fields and the other parts). */
  prefixHex: string;
  contentHex: string;
  /** a change the encoding made: spaces added to a fixed text field, or a BCD pad nibble. */
  pad?: 'spaces' | 'nibble';
}

function encodeValue(de: number, def: FieldDef, value: string, numbers: 'ascii' | 'bcd'): Omit<WirePart, 'offset' | 'size'> {
  const f = def.fmt;
  const num = (digits: string, pad: 'left0' | 'right0' | 'rightF') => (numbers === 'ascii' ? ascii(digits) : bcd(digits, pad));
  switch (f.kind) {
    case 'n':
      return { kind: 'field', de, prefixHex: '', contentHex: num(value, 'left0'), pad: numbers === 'bcd' && value.length % 2 ? 'nibble' : undefined };
    case 'xn':
      return { kind: 'field', de, prefixHex: '', contentHex: ascii(value[0]!) + num(value.slice(1), 'left0'), pad: numbers === 'bcd' && f.len % 2 ? 'nibble' : undefined };
    case 'text':
      return { kind: 'field', de, prefixHex: '', contentHex: ascii(value.padEnd(f.len, ' ')), pad: value.length < f.len ? 'spaces' : undefined };
    case 'b':
      return { kind: 'field', de, prefixHex: '', contentHex: cleanHex(value).toUpperCase() };
    case 'var': {
      let content: string;
      let len: number;
      let pad: WirePart['pad'];
      if (f.content === 'b') { content = cleanHex(value).toUpperCase(); len = content.length / 2; }
      else if (f.content === 'text') { content = ascii(value); len = value.length; }
      else {
        const v = f.content === 'z' ? normTrack(value) : value;
        content = num(v, f.content === 'z' ? 'rightF' : 'right0');
        len = v.length;
        if (numbers === 'bcd' && len % 2) pad = 'nibble';
      }
      const prefixHex = numbers === 'ascii'
        ? ascii(String(len).padStart(f.lenDigits, '0'))
        : String(len).padStart(f.lenDigits === 2 ? 2 : 4, '0');
      return { kind: 'field', de, prefixHex, contentHex: content, pad };
    }
  }
}

export interface BuildInput {
  mti: string;
  /** data element number → value as typed (text, digits, or hex for binary fields). */
  fields: Record<number, string>;
  dialect: DialectId;
  header: HeaderId;
}

export interface BuildResult {
  mtiProblem?: MtiProblem;
  problems: Record<number, FieldProblem>;
  /** the length header cannot hold the message length (more than 9999 or 65535 bytes). */
  headerProblem?: { max: number; got: number };
  /** the bits set, ascending: 1 (secondary bitmap) when a field above 64 is present, then the fields. */
  bits: number[];
  /** the bitmap value (8 or 16 bytes), hex, whatever the dialect writes on the wire. */
  bitmapHex: string;
  ok: boolean;
  /** the message on the wire, part by part; empty unless ok. */
  parts: WirePart[];
  /** the whole message, hex ('' unless ok). */
  hex: string;
  length: number;
}

/** The fields' bitmap: bit 1 set when any field above 64 is present. */
export function bitmapOf(des: number[]): { bits: number[]; bytes: number[] } {
  const sorted = [...new Set(des)].filter((d) => d >= 2 && d <= 128).sort((a, b) => a - b);
  const secondary = sorted.some((d) => d > 64);
  const bits = secondary ? [1, ...sorted] : sorted;
  const bytes = new Array(secondary ? 16 : 8).fill(0);
  for (const b of bits) bytes[(b - 1) >> 3] |= 0x80 >> ((b - 1) & 7);
  return { bits, bytes };
}

export function buildIso(input: BuildInput): BuildResult {
  const d = dialectOf(input.dialect);
  const des = Object.keys(input.fields).map(Number).sort((a, b) => a - b);
  const problems: Record<number, FieldProblem> = {};
  for (const de of des) {
    const p = de === 65 || de < 2 || de > 128 ? { code: 'undefined' as const } : checkField(de, input.fields[de]!);
    if (p) problems[de] = p;
  }
  const mtiProblem: MtiProblem | undefined = !/^\d{4}$/.test(input.mti) ? 'digits' : input.mti[0] !== '0' ? 'version' : undefined;
  const { bits, bytes } = bitmapOf(des.filter((de) => !(de in problems) || problems[de]!.code !== 'undefined'));
  const bitmapHex = bytesToHex(bytes);
  const res: BuildResult = { mtiProblem, problems, bits, bitmapHex, ok: false, parts: [], hex: '', length: 0 };
  if (mtiProblem || Object.keys(problems).length) return res;

  const body: Omit<WirePart, 'offset' | 'size'>[] = [];
  body.push({ kind: 'mti', prefixHex: '', contentHex: d.numbers === 'ascii' ? ascii(input.mti) : input.mti });
  const bm = (hex: string) => (d.bitmap === 'hex' ? ascii(hex) : hex);
  body.push({ kind: 'bitmap', de: 0, prefixHex: '', contentHex: bm(bitmapHex.slice(0, 16)) });
  if (bytes.length === 16) body.push({ kind: 'bitmap', de: 1, prefixHex: '', contentHex: bm(bitmapHex.slice(16)) });
  for (const de of des) body.push(encodeValue(de, FIELD_DEFS[de]!, input.fields[de]!, d.numbers));

  const bodyLen = body.reduce((n, p) => n + (p.prefixHex.length + p.contentHex.length) / 2, 0);
  if (input.header !== 'none') {
    const max = input.header === 'bin2' ? 0xffff : 9999;
    if (bodyLen > max) { res.headerProblem = { max, got: bodyLen }; return res; }
    const headerHex = input.header === 'bin2' ? bodyLen.toString(16).toUpperCase().padStart(4, '0') : ascii(String(bodyLen).padStart(4, '0'));
    body.unshift({ kind: 'header', prefixHex: '', contentHex: headerHex });
  }
  let offset = 0;
  res.parts = body.map((p) => {
    const size = (p.prefixHex.length + p.contentHex.length) / 2;
    const part = { ...p, offset, size };
    offset += size;
    return part;
  });
  res.hex = res.parts.map((p) => p.prefixHex + p.contentHex).join('');
  res.length = offset;
  res.ok = true;
  return res;
}

// ---------------------------------------------------------------- reading a message back in

/** A message (hex, in a dialect) as builder fields, for "edit as a message"; the decoder's error when it does not decode. */
export function messageToFields(hex: string, dialect: DialectId, header: HeaderId): { mti: string; fields: [number, string][] } | { error: string } {
  const d = decodeIso(hex, dialect, header);
  if (d.error || !d.mti) return { error: d.error?.message ?? 'No message entered.' };
  return {
    mti: d.mti.value,
    // fixed text fields come back with the spaces the encoding added; the builder adds them again
    fields: d.fields.map((f) => [f.de, FIELD_DEFS[f.de]!.fmt.kind === 'text' ? f.value.replace(/ +$/, '') : f.value]),
  };
}

// ---------------------------------------------------------------- DE 55 as a list of tags

export interface Tag { tag: string; value: string }

/** DE 55 as a flat list of primitive tags, or null when it does not parse as one (empty input gives []). */
export function tagsOf(de55: string): Tag[] | null {
  const h = cleanHex(de55);
  if (!h) return [];
  if (!HEX.test(h) || h.length % 2) return null;
  const r = parseTlv(h);
  if (r.error || r.trailingPadding || r.nodes.some((n) => n.constructed)) return null;
  return r.nodes.map((n) => ({ tag: n.tag, value: n.valueHex }));
}

/** The tags back to DE 55 hex; a value that is not whole hex bytes makes it null. */
export function tagsToHex(tags: Tag[]): string | null {
  let out = '';
  for (const t of tags) {
    const v = cleanHex(t.value).toUpperCase();
    if (!HEX.test(v) || v.length % 2 || !/^[0-9A-F]{2,6}$/i.test(t.tag)) return null;
    out += t.tag.toUpperCase() + encodeLength(v.length / 2) + v;
  }
  return out;
}

/** Common tags of an authorisation request's DE 55 (EMV 4.4 Book 3 Annex A, Book 4), offered when adding a tag. */
export const DE55_TAGS = ['9F26', '9F27', '9F10', '9F37', '9F36', '95', '9A', '9C', '9F02', '9F03', '5F2A', '82', '9F1A', '9F33', '9F34', '9F35', '84', '9F09', '9F1E', '9F41', '5F34', '91', '8A'];

// ---------------------------------------------------------------- templates (made-up test data)

/** The test card used across the site's examples (a published Visa test PAN); expiry, track data and keys are made up. */
const PAN = '4761739001010010';
const DE55_ARQC = '9F26088E19ED4B98AE5A419F2701809F100706011203A000009F37049BADBCAB9F36020027950500000400009A032611309C01009F02060000000025505F2A020986820239009F1A0200769F3303E0F0C8';

export interface IsoTemplate { id: 'emv-auth' | 'auth-resp' | 'financial' | 'reversal' | 'echo' | 'blank'; mti: string; fields: [number, string][] }

export const ISO_TEMPLATES: IsoTemplate[] = [
  { id: 'emv-auth', mti: '0100', fields: [
    [2, PAN], [3, '000000'], [4, '000000002550'], [7, '1130143015'], [11, '000123'], [12, '143015'], [13, '1130'], [14, '2812'],
    [22, '051'], [23, '001'], [35, `${PAN}=28122011234567800000`], [37, '633414000123'], [41, 'TERM0001'], [42, 'MERCHANT0000001'],
    [49, '986'], [52, '1A2B3C4D5E6F7081'], [55, DE55_ARQC],
  ] },
  { id: 'auth-resp', mti: '0110', fields: [
    [2, PAN], [3, '000000'], [4, '000000002550'], [7, '1130143016'], [11, '000123'], [37, '633414000123'], [38, 'A1B2C3'], [39, '00'],
    [41, 'TERM0001'], [42, 'MERCHANT0000001'], [49, '986'], [55, '910A3D6E8A01B2C3D4E500008A023030'],
  ] },
  { id: 'financial', mti: '0200', fields: [
    [2, PAN], [3, '000000'], [4, '000000004990'], [7, '1130150210'], [11, '000124'], [12, '150210'], [13, '1130'], [14, '2812'],
    [22, '901'], [25, '00'], [35, `${PAN}=28122011234567800000`], [37, '633415000124'], [41, 'TERM0001'], [42, 'MERCHANT0000001'], [49, '986'],
  ] },
  { id: 'reversal', mti: '0400', fields: [
    [2, PAN], [3, '000000'], [4, '000000002550'], [7, '1130143115'], [11, '000125'], [12, '143115'], [13, '1130'], [37, '633414000123'],
    [41, 'TERM0001'], [42, 'MERCHANT0000001'], [49, '986'],
    // original MTI 0100, STAN 000123, transmission date and time 1130143015, acquiring and forwarding institution IDs
    [90, '010000012311301430150000087654300000000000'],
  ] },
  { id: 'echo', mti: '0800', fields: [[7, '1130150000'], [11, '000126'], [70, '301']] },
  { id: 'blank', mti: '0100', fields: [] },
];

export const templateOf = (id: IsoTemplate['id']) => ISO_TEMPLATES.find((t) => t.id === id)!;
