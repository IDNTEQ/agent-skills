/**
 * DGI / perso data decoder.
 *
 * Parses EMV CPS STORE DATA DGI streams (EMV Card Personalization
 * Specification v1.0 §2.2):
 *   DGI (2 bytes) | length (1 byte 00–FE, or FF + 2 bytes 0000–FFFE) | data
 *
 * The dictionary is limited to what CPS v1.0 Annex A defines as common DGIs.
 * Scheme-specific DGIs (Visa VSDC, M/Chip and others) are not named: the
 * scheme personalization specs are needed for those.
 *
 * Framing: some bureau CPS files put an 8802 marker in front of every DGI
 * (8802 | DGI | length | data), as in the files the CPS extractor reads. With
 * framing 'auto' a stream that starts with 8802 and parses completely in that
 * framing is read that way; otherwise the plain CPS framing is used. Either can
 * be forced.
 *
 * Masking: CPS §2.2 states that data in a DGI whose first identifier byte is
 * 80–8F is always encrypted. Those DGIs are hidden by default. No check value
 * is computed from them: the bytes are ciphertext (or RSA key material), so a
 * KCV over them would mean nothing.
 */
import { hexToBytes, bytesToHex } from './hex';
import { parseTlv, tlvIsClean, type TlvResult } from './tlv';

type DgiKind = 'tlv' | 'encrypted' | 'kcv' | 'pin-counters' | 'data';
interface DgiMeta { name: string; kind: DgiKind; note?: string }

// EMV CPS v1.0 Annex A, Table 1 (payment application) and Table 17 (PSE).
const DGI_DICT: Record<string, DgiMeta> = {
  '8000': { name: 'DES keys: UDK, MAC key, ENC key', kind: 'encrypted', note: 'CPS Annex A Table 2' },
  '9000': { name: 'Key check values for the DES keys in DGI 8000', kind: 'kcv', note: 'CPS Annex A Table 3 (not encrypted)' },
  '8010': { name: 'Reference PIN block (offline PIN)', kind: 'encrypted', note: 'CPS Annex A Table 4' },
  '9010': { name: 'PIN-related data: PIN Try Counter (9F17) and PIN Try Limit', kind: 'pin-counters', note: 'CPS Annex A Table 6 (not encrypted)' },
  '8101': { name: 'ICC private key exponent (DDA / PIN encipherment)', kind: 'encrypted', note: 'CPS Annex A Table 8' },
  '8102': { name: 'ICC PIN encipherment private key exponent', kind: 'encrypted', note: 'CPS Annex A Table 9' },
  '8103': { name: 'ICC key modulus (DDA / PIN encipherment)', kind: 'encrypted', note: 'CPS Annex A Table 10' },
  '8104': { name: 'ICC PIN encipherment key modulus', kind: 'encrypted', note: 'CPS Annex A Table 11' },
  '9102': { name: 'SELECT response data (FCI Proprietary Template A5)', kind: 'tlv', note: 'CPS Annex A Table 14 / Table 19' },
  '9104': { name: 'GET PROCESSING OPTIONS response data (AIP, AFL)', kind: 'tlv', note: 'CPS Annex A Table 15' },
};

function metaFor(dgi: string): DgiMeta {
  const known = DGI_DICT[dgi];
  if (known) return known;
  const hi = parseInt(dgi.slice(0, 2), 16);
  const lo = parseInt(dgi.slice(2), 16);
  if (hi >= 0x01 && hi <= 0x1e) return { name: `Record data: SFI ${hi}, record ${lo} (template 70)`, kind: 'tlv', note: 'CPS record DGI' };
  if (hi === 0x82 && lo >= 1 && lo <= 5) return { name: 'ICC private key CRT constant (DDA / PIN encipherment)', kind: 'encrypted', note: 'CPS Annex A Table 12' };
  if (hi === 0x83 && lo >= 1 && lo <= 5) return { name: 'ICC PIN encipherment private key CRT constant', kind: 'encrypted', note: 'CPS Annex A Table 13' };
  if (hi === 0x80 && lo >= 0x11 && lo <= 0x1f) return { name: 'Duplicate reference PIN block', kind: 'encrypted', note: 'CPS Annex A Table 5 (801n)' };
  if (hi === 0x90 && lo >= 0x11 && lo <= 0x1f) return { name: 'Duplicate PIN-related data: PIN Try Counter and PIN Try Limit', kind: 'pin-counters', note: 'CPS Annex A Table 7 (901n)' };
  if (hi >= 0x80 && hi <= 0x8f) return { name: 'Encrypted DGI (not defined in CPS Annex A)', kind: 'encrypted', note: 'first byte 80–8F: always encrypted (CPS §2.2)' };
  return { name: 'DGI not defined in CPS Annex A (scheme-specific or proprietary)', kind: 'data' };
}

/**
 * Presence checklists. These list the common DGIs of CPS v1.0 Annex A; they are
 * not scheme requirements (CPS marks most contents conditional or optional).
 */
const TEMPLATES: Record<string, { label: string; ids: string[]; needsRecord: boolean }> = {
  'cps-payment': { label: 'CPS common DGIs, payment application', ids: ['8000', '9000', '9102', '9104'], needsRecord: true },
  'cps-pse': { label: 'CPS common DGIs, PSE', ids: ['9102'], needsRecord: true },
  'none': { label: 'No checklist', ids: [], needsRecord: false },
};

export interface DgiEntry {
  dgi: string;
  length: number;
  dataHex: string;
  meta: DgiMeta;
  /** true when the data is hidden (encrypted DGI, reveal not requested). */
  masked?: boolean;
  /** plain-language reading of the data for the non-TLV kinds. */
  decoded?: string;
  tlv?: TlvResult;
  offset: number;
  error?: string;
}
export interface DgiChecklist {
  template: string;
  /** listed DGIs found with data. */
  present: number;
  total: number;
  missing: string[];
  /** listed DGIs found but with zero-length data. */
  empty: string[];
}
export type DgiFraming = 'auto' | 'plain' | 'marked';
export interface DgiResult {
  entries: DgiEntry[];
  /** framing the stream was read with: plain CPS, or each DGI preceded by 8802. */
  framing: 'plain' | 'marked';
  checklist?: DgiChecklist;
  error?: string;
  errorOffset?: number;
}

export function parseDgi(input: string, template = 'none', revealKeys = false, framing: DgiFraming = 'auto'): DgiResult {
  let bytes: Uint8Array;
  try { bytes = hexToBytes(input); } catch (e) { return { entries: [], framing: framing === 'marked' ? 'marked' : 'plain', error: (e as Error).message }; }
  if (framing === 'auto') {
    if (bytes[0] === 0x88 && bytes[1] === 0x02) {
      const marked = parseFramed(bytes, template, revealKeys, true);
      if (!marked.error) return marked;
    }
    return parseFramed(bytes, template, revealKeys, false);
  }
  return parseFramed(bytes, template, revealKeys, framing === 'marked');
}

function parseFramed(bytes: Uint8Array, template: string, revealKeys: boolean, marked: boolean): DgiResult {
  const entries: DgiEntry[] = [];
  const framing = marked ? 'marked' : 'plain';
  const fail = (offset: number, error: string): DgiResult => ({ entries, framing, errorOffset: offset, error, checklist: buildChecklist(entries, template) });
  let i = 0;
  while (i < bytes.length) {
    if (marked) {
      if (bytes[i] !== 0x88 || bytes[i + 1] !== 0x02) {
        return fail(i, `Expected the 8802 marker at byte ${i}, found ${bytesToHex(bytes.slice(i, i + 2))}`);
      }
      i += 2;
    }
    if (i + 3 > bytes.length) {
      return fail(i, `Truncated DGI header at byte ${i}: ${bytes.length - i} byte(s) left, a DGI needs a 2-byte identifier and a length`);
    }
    const dgi = bytesToHex(bytes.slice(i, i + 2));
    const lenPos = i + 2;
    let length = bytes[lenPos]!;
    let dataStart = lenPos + 1;
    if (length === 0xff) {
      if (lenPos + 3 > bytes.length) return fail(lenPos, `Truncated extended length for DGI ${dgi} at byte ${lenPos}`);
      length = (bytes[lenPos + 1]! << 8) | bytes[lenPos + 2]!;
      if (length === 0xffff) return fail(lenPos, `DGI ${dgi}: extended length FFFF is not allowed (CPS §2.2: 0000–FFFE)`);
      dataStart = lenPos + 3;
    }
    const dataEnd = dataStart + length;
    if (dataEnd > bytes.length) {
      const entry = buildEntry(dgi, bytesToHex(bytes.slice(dataStart, bytes.length)), i, revealKeys, length);
      entry.error = `Declared ${length} bytes, only ${bytes.length - dataStart} present`;
      entries.push(entry);
      return fail(dataStart, `DGI ${dgi}: ${entry.error}`);
    }
    entries.push(buildEntry(dgi, bytesToHex(bytes.slice(dataStart, dataEnd)), i, revealKeys, length));
    i = dataEnd;
  }
  return { entries, framing, checklist: buildChecklist(entries, template) };
}

/** Decode DGIs that were already split out (e.g. by the CPS file extractor). */
export function describeDgis(items: { dgi: string; dataHex: string; offset: number; length: number; error?: string }[], template = 'none', revealKeys = false): DgiResult {
  const entries = items.map((d) => {
    const e = buildEntry(d.dgi, d.dataHex, d.offset, revealKeys, d.length);
    if (d.error) e.error = d.error;
    return e;
  });
  return { entries, framing: 'marked', checklist: buildChecklist(entries, template) };
}

function buildEntry(dgi: string, dataHex: string, offset: number, revealKeys: boolean, length: number): DgiEntry {
  const meta = metaFor(dgi);
  const entry: DgiEntry = { dgi, length, dataHex, meta, offset };
  const complete = dataHex.length / 2 === length;
  if (meta.kind === 'encrypted') {
    if (!revealKeys) entry.masked = true;
  } else if (meta.kind === 'tlv') {
    const tlv = parseTlv(dataHex);
    // Keep the TLV view only when it is a clean parse; otherwise show the raw bytes.
    if (complete && tlvIsClean(tlv)) entry.tlv = tlv;
  } else if (meta.kind === 'kcv' && complete) {
    if (length > 0 && length % 3 === 0) entry.decoded = `Key check values (3 bytes each, in key order): ${dataHex.match(/.{6}/g)!.join(' ')}`;
  } else if (meta.kind === 'pin-counters' && complete) {
    if (length === 2) entry.decoded = `PIN Try Counter ${parseInt(dataHex.slice(0, 2), 16)}, PIN Try Limit ${parseInt(dataHex.slice(2, 4), 16)}`;
  }
  return entry;
}

function buildChecklist(entries: DgiEntry[], template: string): DgiChecklist | undefined {
  const tpl = TEMPLATES[template];
  if (!tpl || (!tpl.ids.length && !tpl.needsRecord)) return undefined;
  const withData = new Set(entries.filter((e) => e.length > 0 && !e.error).map((e) => e.dgi));
  const seen = new Set(entries.map((e) => e.dgi));
  const isRecord = (d: string) => { const hi = parseInt(d.slice(0, 2), 16); return hi >= 0x01 && hi <= 0x1e; };
  const missing = tpl.ids.filter((r) => !seen.has(r));
  const empty = tpl.ids.filter((r) => seen.has(r) && !withData.has(r));
  let present = tpl.ids.length - missing.length - empty.length;
  let total = tpl.ids.length;
  if (tpl.needsRecord) {
    total++;
    if ([...withData].some(isRecord)) present++;
    else if ([...seen].some(isRecord)) empty.push('record DGI (01nn–1Enn)');
    else missing.push('any record DGI (01nn–1Enn)');
  }
  return { template: tpl.label, present, total, missing, empty };
}

export const DGI_TEMPLATES = Object.entries(TEMPLATES).map(([id, t]) => ({ id, label: t.label }));

/**
 * Default sample for the DGI tool (made-up test values): a record DGI, the
 * SELECT and GPO response data, the DES key block and a key check value.
 * Lengths are consistent: 0101 carries 16 bytes (70 0E + 14), 9102 carries 12
 * (A5 0A + 10), 9104 carries 10.
 */
export const DGI_SAMPLE = '0101 10 70 0E 5A 08 4000 0000 0000 0002 5F34 01 00  9102 0C A5 0A 50 08 5445535420415050  9104 0A 82 02 5C00 94 04 08010100  8000 10 00112233445566778899AABBCCDDEEFF  9000 03 08D7B4';
