/**
 * APDU decoder — ISO 7816-4 + EMV. Data-driven instruction and status-word
 * tables. Tolerates tracer noise (direction markers, labels, timestamps,
 * spacing): the noise is removed before the hex is extracted, so it can never
 * leak into the APDU bytes.
 *
 * Command data is TLV-parsed only where the data really is BER-TLV (GET
 * PROCESSING OPTIONS, tag 83). GENERATE AC data is the CDOL-ordered values
 * with no tags or lengths (EMV Book 3 §6.5.5.3) and is shown raw.
 */
import { hexToBytes, bytesToHex, normalizeHex } from './hex';
import { parseTlv, tlvIsClean, type TlvResult } from './tlv';

interface InsDef {
  name: string;
  p1p2?: (p1: number, p2: number) => string;
  /** Why the command data is not TLV-parsed, when that needs saying. */
  dataNote?: string;
}

const hex2 = (n: number) => n.toString(16).padStart(2, '0').toUpperCase();

// keyed by INS byte (hex); entries that depend on the class are resolved in insFor().
const INS: Record<string, InsDef> = {
  '0E': { name: 'ERASE BINARY' },
  '20': { name: 'VERIFY (PIN)', p1p2: (_p1, p2) => `Qualifier ${hex2(p2)}` },
  '70': { name: 'MANAGE CHANNEL' },
  '82': { name: 'EXTERNAL AUTHENTICATE / ISSUER AUTHENTICATE' },
  '84': { name: 'GET CHALLENGE' },
  '88': { name: 'INTERNAL AUTHENTICATE' },
  'A4': { name: 'SELECT', p1p2: (p1) => (p1 === 0x04 ? 'Select by name (AID/DF)' : p1 === 0x00 ? 'Select by FID' : `P1=${hex2(p1)}`) },
  'A8': { name: 'GET PROCESSING OPTIONS (GPO)' },
  'B0': { name: 'READ BINARY' },
  'B2': { name: 'READ RECORD', p1p2: (p1, p2) => {
    const sfi = (p2 >> 3) & 0x1f;
    const where = sfi === 0 ? 'currently selected EF' : `SFI ${sfi}`;
    if ((p2 & 0x07) !== 0x04) return `P2 low bits ${(p2 & 0x07).toString(2).padStart(3, '0')}: not the "P1 is a record number" mode EMV uses (100); ${where}`;
    if (p1 === 0) return `P1=00 is not a record number (ISO 7816-4: current record); ${where}`;
    return `Record ${p1}, ${where}`;
  } },
  'C0': { name: 'GET RESPONSE' },
  'CA': { name: 'GET DATA', p1p2: (p1, p2) => `Object ${(p1 << 8 | p2).toString(16).toUpperCase().padStart(4, '0')}` },
  'D0': { name: 'WRITE BINARY' },
  'D2': { name: 'WRITE RECORD' },
  'DA': { name: 'PUT DATA', p1p2: (p1, p2) => `Object ${(p1 << 8 | p2).toString(16).toUpperCase().padStart(4, '0')}`, dataNote: 'value of the object named by P1 P2 (plus a MAC under secure messaging); shown raw' },
  'DC': { name: 'UPDATE RECORD' },
  'AE': { name: 'GENERATE APPLICATION CRYPTOGRAM (GENERATE AC)', p1p2: (p1) => {
    // EMV 4.4 Book 3 Table 12.
    const t = (p1 >> 6) & 0x03;
    const type = t === 0 ? 'AAC (decline)' : t === 1 ? 'TC (approve)' : t === 2 ? 'ARQC (online)' : 'RFU';
    const sig = (p1 >> 3) & 0x03;
    const sigNote = sig === 2 ? ', CDA signature requested' : sig === 1 ? ', XDA signature requested' : sig === 3 ? ', signature bits RFU' : '';
    return `Requested: ${type}${sigNote}`;
  }, dataNote: 'CDOL-related data: the values in CDOL order with no tags or lengths, so it is not TLV-parsed' },
};

// INS E2 depends on the class: with a proprietary class (80 / 84) it is the
// GlobalPlatform STORE DATA command; with an inter-industry class it is
// ISO 7816-4 APPEND RECORD.
//
// STORE DATA P1, GlobalPlatform Card Specification 2.2.1 §11.11.2.1, Table 11-81:
//   b8      1 = last block
//   b7-b6   00 no general encryption information or non-encrypted data,
//           01 application-dependent encryption, 10 RFU, 11 encrypted data
//   b5-b4   00 no general data structure information, 01 DGI format,
//           10 BER-TLV format, 11 RFU
//   b3-b1   RFU
//   P2      block number
// EMV CPS v1.0 (Table 18) predates the structure bits: its STORE DATA carries
// DGIs with b5-b4 = 00, and calls b7-b6 = 00 / 11 "no DGI" / "all DGIs"
// encrypted. The decoder names DGI only when P1 says so and mentions the CPS
// reading for 00.
type StoreDataLayout = 'dgi' | 'ber-tlv' | 'unstated' | 'rfu';
export function storeDataP1(p1: number): { last: boolean; encryption: string; layout: StoreDataLayout; structure: string; rfuBits: boolean; encrypted: boolean } {
  const enc = (p1 >> 5) & 0x03;
  const st = (p1 >> 3) & 0x03;
  const encryption = enc === 0 ? 'no general encryption information, or data not encrypted'
    : enc === 1 ? 'application-dependent encryption'
    : enc === 3 ? 'encrypted data' : 'encryption indicator RFU (10)';
  const layout: StoreDataLayout = st === 1 ? 'dgi' : st === 2 ? 'ber-tlv' : st === 0 ? 'unstated' : 'rfu';
  const structure = layout === 'dgi' ? 'DGI format'
    : layout === 'ber-tlv' ? 'BER-TLV format'
    : layout === 'unstated' ? 'no data structure information in P1 (EMV CPS v1.0 sends DGIs this way)'
    : 'data structure indicator RFU (11)';
  return { last: (p1 & 0x80) !== 0, encryption, layout, structure, rfuBits: (p1 & 0x07) !== 0, encrypted: enc === 3 };
}

const STORE_DATA: InsDef = {
  name: 'STORE DATA',
  p1p2: (p1, p2) => {
    const d = storeDataP1(p1);
    return `${d.last ? 'Last block' : 'Not the last block'}, ${d.encryption}, ${d.structure}, block number ${p2}${d.rfuBits ? `; P1 b3-b1 = ${(p1 & 0x07).toString(2).padStart(3, '0')} are RFU in GP 2.2.1` : ''}`;
  },
};
const APPEND_RECORD: InsDef = { name: 'APPEND RECORD' };

function insFor(cla: number, insHex: string): InsDef | undefined {
  if (insHex === 'E2') return (cla & 0x80) ? STORE_DATA : APPEND_RECORD;
  return INS[insHex];
}

/**
 * SW1SW2 decode: exact matches then ranged patterns. `insHex` is the
 * instruction the status answers, when known; 63Cx is only "PIN tries
 * remaining" after VERIFY.
 */
export function decodeSw(sw: string, insHex?: string): string {
  const s = sw.toUpperCase();
  const exact: Record<string, string> = {
    '9000': 'Success: normal processing',
    '6200': 'Warning: state unchanged',
    '6281': 'Returned data may be corrupted',
    '6282': 'End of file/record reached before reading Le bytes',
    '6283': 'Selected file invalidated / blocked',
    '6284': 'FCI not formatted per 5.3.5',
    '6300': 'Warning: state changed (verification failed)',
    '6400': 'Execution error: state unchanged',
    '6500': 'Execution error: memory changed',
    '6581': 'Memory failure',
    '6700': 'Wrong length',
    '6800': 'CLA function not supported',
    '6881': 'Logical channel not supported',
    '6882': 'Secure messaging not supported',
    '6900': 'Command not allowed',
    '6982': 'Security status not satisfied',
    '6983': 'Authentication method blocked (PIN blocked)',
    '6984': 'Referenced data invalidated',
    '6985': 'Conditions of use not satisfied',
    '6986': 'Command not allowed (no current EF)',
    '6987': 'Expected secure messaging data objects missing',
    '6988': 'Secure messaging data objects incorrect',
    '6A80': 'Incorrect parameters in the data field',
    '6A81': 'Function not supported',
    '6A82': 'File or application not found',
    '6A83': 'Record not found',
    '6A84': 'Not enough memory space in the file',
    '6A86': 'Incorrect parameters P1-P2',
    '6A88': 'Referenced data not found',
    '6B00': 'Wrong parameters P1-P2',
    '6D00': 'Instruction code not supported or invalid',
    '6E00': 'Class not supported',
    '6F00': 'No precise diagnosis',
  };
  if (exact[s]) return exact[s];
  const sw1 = s.slice(0, 2), sw2 = s.slice(2, 4);
  const n = parseInt(sw2, 16);
  if (sw1 === '61') {
    return n === 0
      ? 'Success: more response bytes available (SW2 = 00: 256 or more); use GET RESPONSE'
      : `Success: ${n} more response bytes available (GET RESPONSE)`;
  }
  if (sw1 === '6C') return `Wrong Le: retry with Le = ${sw2} (${n === 0 ? 256 : n} bytes)`;
  if (sw1 === '63' && sw2[0] === 'C') {
    const x = parseInt(sw2[1]!, 16);
    if (insHex === '20') return `Verification failed: ${x} PIN tries remaining`;
    return `Warning: state changed, counter = ${x} (after VERIFY: ${x} PIN tries remaining)`;
  }
  if (sw1 === '62') return 'Warning: state of non-volatile memory unchanged';
  if (sw1 === '69') return 'Command not allowed';
  if (sw1 === '6A') return 'Wrong parameters';
  return 'Unknown status word';
}

export interface ApduLine {
  kind: 'command' | 'response';
  raw: string;
  cla?: string;
  ins?: string;
  insName?: string;
  p1?: string; p2?: string; p1p2Note?: string;
  /** ISO 7816-4 case: 1, 2, 3, 4 (short) or 2E, 3E, 4E (extended). */
  apduCase?: string;
  lc?: number; data?: string; le?: number;
  /** Why the data is shown raw (not TLV-parsed). */
  dataNote?: string;
  dataTlv?: TlvResult;
  sw?: string; swMeaning?: string;
  claNote?: string;
  /** e.g. the direction was guessed because the line had no marker. */
  note?: string;
  error?: string;
  /** For a log line that could not be read: its 1-based line number and the 0-based character offset of the problem. */
  line?: number;
  offset?: number;
}

/** Class byte per ISO/IEC 7816-4 §5.1.1; proprietary classes per the EMV / GlobalPlatform convention. */
function decodeCla(cla: number): string {
  if (cla === 0xff) return 'invalid class byte (FF)';
  const notes: string[] = [];
  if ((cla & 0x80) === 0x80) {
    // Proprietary class. EMV uses 80 and 84 (84 = with secure messaging).
    notes.push('proprietary');
    if ((cla & 0x0c) !== 0) notes.push('secure messaging');
    const ch = cla & 0x03;
    if (ch) notes.push(`logical channel ${ch}`);
    return notes.join(', ');
  }
  if ((cla & 0xe0) === 0x00) {
    // First inter-industry values: b4-b3 secure messaging, b2-b1 channel 0-3.
    notes.push('inter-industry');
    if (cla & 0x10) notes.push('command chaining');
    const sm = (cla >> 2) & 0x03;
    if (sm) notes.push(sm === 1 ? 'secure messaging (proprietary format)' : sm === 2 ? 'secure messaging (header not authenticated)' : 'secure messaging (header authenticated)');
    const ch = cla & 0x03;
    if (ch) notes.push(`logical channel ${ch}`);
    return notes.join(', ');
  }
  if ((cla & 0xc0) === 0x40) {
    // Further inter-industry values: b6 secure messaging, b4-b1 channel 4-19.
    notes.push('inter-industry');
    if (cla & 0x10) notes.push('command chaining');
    if (cla & 0x20) notes.push('secure messaging');
    notes.push(`logical channel ${4 + (cla & 0x0f)}`);
    return notes.join(', ');
  }
  return 'inter-industry (reserved for future use)';
}

/** Decode a single command APDU (hex). */
export function decodeCommand(hex: string): ApduLine {
  let bytes: Uint8Array;
  try { bytes = hexToBytes(hex); } catch (e) { return { kind: 'command', raw: normalizeHex(hex).toUpperCase(), error: (e as Error).message }; }
  if (bytes.length < 4) return { kind: 'command', raw: bytesToHex(bytes), error: 'Command APDU must be at least 4 bytes (CLA INS P1 P2)' };
  const cla = bytes[0]!, ins = bytes[1]!, p1 = bytes[2]!, p2 = bytes[3]!;
  const insHex = hex2(ins);
  const insDef = insFor(cla, insHex);
  const line: ApduLine = {
    kind: 'command',
    raw: bytesToHex(bytes),
    cla: hex2(cla),
    ins: insHex,
    insName: insDef?.name ?? 'Unknown / proprietary instruction',
    p1: hex2(p1),
    p2: hex2(p2),
    claNote: decodeCla(cla),
  };
  if (insDef?.p1p2) line.p1p2Note = insDef.p1p2(p1, p2);

  // Case detection (ISO 7816-4: short and extended length fields).
  const n = bytes.length;
  let dataStart = 0;
  if (n === 4) {
    line.apduCase = '1';
  } else if (n === 5) {
    line.apduCase = '2';
    line.le = bytes[4] === 0 ? 256 : bytes[4]!;
  } else if (bytes[4] === 0) {
    // Extended length: 00 followed by two length bytes.
    if (n < 7) {
      line.error = 'Malformed length: Lc = 00 followed by a single byte (neither a short nor an extended APDU)';
    } else if (n === 7) {
      line.apduCase = '2E';
      const le = (bytes[5]! << 8) | bytes[6]!;
      line.le = le === 0 ? 65536 : le;
    } else {
      const lc = (bytes[5]! << 8) | bytes[6]!;
      dataStart = 7;
      if (lc === 0) line.error = 'Malformed extended APDU: Lc = 0000 but more bytes follow';
      else if (n === 7 + lc) { line.apduCase = '3E'; line.lc = lc; }
      else if (n === 7 + lc + 2) {
        line.apduCase = '4E'; line.lc = lc;
        const le = (bytes[7 + lc]! << 8) | bytes[8 + lc]!;
        line.le = le === 0 ? 65536 : le;
      } else if (n < 7 + lc) line.error = `Truncated: extended Lc declares ${lc} data bytes, only ${n - 7} present`;
      else line.error = `Length mismatch: extended Lc declares ${lc} data bytes, but ${n - 7 - lc} bytes follow them (expected 0, or 2 for Le)`;
    }
  } else {
    const lc = bytes[4]!;
    dataStart = 5;
    if (n === 5 + lc) { line.apduCase = '3'; line.lc = lc; }
    else if (n === 6 + lc) { line.apduCase = '4'; line.lc = lc; line.le = bytes[5 + lc] === 0 ? 256 : bytes[5 + lc]!; }
    else if (n < 5 + lc) line.error = `Truncated: Lc declares ${lc} data bytes, only ${n - 5} present`;
    else line.error = `Length mismatch: Lc declares ${lc} data bytes, but ${n - 5 - lc} bytes follow them (expected 0, or 1 for Le)`;
  }

  if (line.lc !== undefined) {
    line.data = bytesToHex(bytes.slice(dataStart, dataStart + line.lc));
    if (insHex === 'A8') {
      // GPO data is tag 83 (Command Template) holding the PDOL-related values.
      const tlv = parseTlv(line.data);
      if (tlvIsClean(tlv)) line.dataTlv = tlv;
    } else if (insDef === STORE_DATA) {
      const d = storeDataP1(p1);
      if (d.encrypted) line.dataNote = 'encrypted data (P1 b7-b6 = 11); shown raw';
      else if (d.layout === 'ber-tlv') {
        const tlv = parseTlv(line.data);
        if (tlvIsClean(tlv)) { line.dataTlv = tlv; line.dataNote = 'BER-TLV data, as P1 states'; }
        else line.dataNote = `P1 says BER-TLV, but the data does not parse as BER-TLV${tlv.error ? ` (${tlv.error})` : ''}; shown raw`;
      } else if (d.layout === 'dgi') line.dataNote = 'DGI-formatted data (DGI, length, data) as P1 states; shown raw, use the DGI decoder';
      else if (d.layout === 'unstated') line.dataNote = 'P1 does not state the data structure; EMV CPS v1.0 personalization sends DGIs (DGI, length, data) this way, so try the DGI decoder; shown raw';
      else line.dataNote = 'data structure indicator RFU; shown raw';
    } else if (insDef?.dataNote) {
      line.dataNote = insDef.dataNote;
    }
  }
  return line;
}

/**
 * Decode a response APDU (data + SW, or just SW). `forIns` is the INS of the
 * command it answers, when known. Response data is TLV-parsed only when the
 * whole field parses cleanly; GET CHALLENGE data (a random number) never is.
 */
export function decodeResponse(hex: string, forIns?: string): ApduLine {
  let bytes: Uint8Array;
  try { bytes = hexToBytes(hex); } catch (e) { return { kind: 'response', raw: normalizeHex(hex).toUpperCase(), error: (e as Error).message }; }
  if (bytes.length < 2) return { kind: 'response', raw: bytesToHex(bytes), error: 'Response must include SW1 SW2 (2 bytes)' };
  const sw = bytesToHex(bytes.slice(-2));
  const data = bytesToHex(bytes.slice(0, -2));
  const line: ApduLine = { kind: 'response', raw: bytesToHex(bytes), sw, swMeaning: decodeSw(sw, forIns) };
  if (data) {
    line.data = data;
    if (forIns !== '84') {
      const tlv = parseTlv(data);
      if (tlvIsClean(tlv)) line.dataTlv = tlv;
    }
  }
  return line;
}

type Dir = 'command' | 'response';

function lineDirection(raw: string): Dir | null {
  if (/c-?apdu|\b(cmd|command|send|sent|tx|out)\b|term(inal)?\s*(->|=>|>>)/i.test(raw)) return 'command';
  if (/r-?apdu|\b(rsp|resp|response|recv|received|rx|in)\b|card\s*(->|=>|>>)|<<|<=|<-/i.test(raw)) return 'response';
  if (/>>|=>|->/.test(raw)) return 'command';
  return null;
}

/** One log line read: the APDU hex, an error with its position, or null (no APDU on the line). */
type LineHex = { hex: string } | { error: string; offset: number } | null;

const blank = (m: string) => ' '.repeat(m.length);
/** Direction arrows: the data starts after the first one. */
const ARROW = /(>>|<<|->|=>|<-|<=)/;
/** "C-APDU:", "Card:", "Send =": a word with a letter that is not a hex digit, ended by : or =. */
const LABEL = /[A-Za-z][\w-]*\s*[:=]/g;
/** Where an annotation after the data begins. */
const ANNOTATION = /\/\/|#|;|[([{|]/;
/** Two-letter words that are labels, not corrupt bytes, when they stand right before the data. */
const KEYWORDS = new Set(['tx', 'rx', 'in', 'to']);
const WORD = /[^\s,:=-]+/g;
const HEX_RUN = /^(0x)?[0-9A-Fa-f]+$/i;

interface Word { text: string; start: number; end: number }
const wordsOf = (s: string, base: number): Word[] =>
  [...s.matchAll(WORD)].map((m) => ({ text: m[0], start: base + m.index!, end: base + m.index! + m[0].length }));

/**
 * Pull the APDU hex out of one log line. Bracketed prefixes, dates and
 * HH:MM:SS timestamps are blanked first (character positions are kept, so an
 * error can name its column). The data starts after the first direction arrow
 * and the first label, if any: at the first word when that is hex, otherwise
 * at the first run of hex words holding at least two bytes. From there to the end of the line (or to an annotation starting
 * with //, #, ;, a bracket or |) every word must be whole hex bytes with an
 * optional 0x prefix; the last two bytes may follow an "SW" / "SW1SW2" label.
 * A word that breaks this is an error with its position: it is never dropped
 * and the rest of the line is not decoded as if it were the APDU.
 * (Written without regex lookbehind so it also loads in older Safari.)
 */
function extractLineHex(raw: string): LineHex {
  if (/^\s*(\/\/|#|;)/.test(raw)) return null; // comment line
  const cleaned = raw
    .replace(/^\s*(\[[^\]]*\]\s*)+/, blank)
    .replace(/\b\d{4}-\d{2}-\d{2}T?/g, blank)
    .replace(/(^|[^0-9A-Fa-f:])(\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?)(?![0-9A-Fa-f:])/g, (_m, a: string, t: string) => a + blank(t));

  let from = 0;
  const arrow = cleaned.match(ARROW);
  if (arrow) from = arrow.index! + arrow[0].length;
  for (const m of cleaned.slice(from).matchAll(LABEL)) {
    const before = cleaned.slice(from, from + m.index!);
    // a label counts only when no data precedes it and it has a non-hex letter
    if (/[0-9A-Fa-f]{4}/.test(before.replace(/[\s:,-]/g, '')) || !/[G-Zg-z]/.test(m[0])) break;
    from += m.index! + m[0].length;
    break;
  }

  const words = wordsOf(cleaned.slice(from), from);
  const gapOk = (a: Word, b: Word) => /^([ \t]+|[ \t]*[:,-][ \t]*)$/.test(cleaned.slice(a.end, b.start));
  // Right after a marker or label, the data may be a single byte (a lone SW1 SW2 split by a typo, say).
  let startIdx = from > 0 && words[0] && /^(0x)?[0-9A-Fa-f]{2,}$/i.test(words[0].text) ? 0 : -1;
  for (let k = 0; k < words.length && startIdx < 0; k++) {
    let digits = 0;
    for (let j = k; j < words.length && HEX_RUN.test(words[j]!.text); j++) {
      if (j > k && !gapOk(words[j - 1]!, words[j]!)) break;
      digits += words[j]!.text.replace(/^0x/i, '').length;
      if (digits >= 4) { startIdx = k; break; }
    }
  }
  if (startIdx < 0) return null;
  const fail = (w: Word, why: string): LineHex => ({ error: `"${w.text}" at character ${w.start + 1}: ${why}`, offset: w.start });

  // A two-character word that is not hex, right before the data, is a corrupt byte rather than a label.
  const prev = words[startIdx - 1];
  if (prev && prev.text.length === 2 && !HEX_RUN.test(prev.text) && !KEYWORDS.has(prev.text.toLowerCase())
    && /^[ \t]+$/.test(cleaned.slice(prev.end, words[startIdx]!.start))) {
    return fail(prev, 'not a hex byte; the line is not decoded');
  }

  const regionStart = words[startIdx]!.start;
  const annot = cleaned.slice(regionStart).search(ANNOTATION);
  const regionEnd = annot < 0 ? cleaned.length : regionStart + annot;
  const region = wordsOf(cleaned.slice(regionStart, regionEnd), regionStart);

  let hex = '';
  let swAt = -1;
  for (let k = 0; k < region.length; k++) {
    const w = region[k]!;
    if (k > 0 && cleaned.slice(region[k - 1]!.end, w.start).includes('=') && swAt !== hex.length) {
      return fail(w, '"=" is not a separator inside APDU data');
    }
    if (swAt < 0 && /^SW(1SW2|12)?$/i.test(w.text)) { swAt = hex.length; continue; }
    if (swAt < 0 && /^SW1$/i.test(w.text) && /^SW2$/i.test(region[k + 1]?.text ?? '')) { swAt = hex.length; k++; continue; }
    if (!/^(0x)?(?:[0-9A-Fa-f]{2})+$/i.test(w.text)) {
      if (/.0x/i.test(w.text)) return fail(w, '0x is only allowed at the start of a value; the line is not decoded');
      if (HEX_RUN.test(w.text)) return fail(w, 'Odd number of hex digits in this group: a digit is missing or extra');
      return fail(w, 'not hex; the line is not decoded');
    }
    hex += w.text.replace(/^0x/i, '');
  }
  if (swAt >= 0 && hex.length - swAt !== 4) {
    const w = region[region.length - 1]!;
    return fail(w, `the status word after the SW label must be 2 bytes, found ${(hex.length - swAt) / 2}`);
  }
  return { hex: hex.toUpperCase() };
}

/**
 * Decode a log or single APDU. Direction markers (>>, <<, C-APDU, R-APDU,
 * terminal/card, send/recv…) set the direction; without one it is inferred
 * from the previous line and the line's own shape, and the guess is noted.
 */
export function decodeApduLog(input: string): ApduLine[] {
  const out: ApduLine[] = [];
  let lastCmdIns: string | undefined;
  const rawLines = input.split(/\r?\n/);
  for (let ln = 0; ln < rawLines.length; ln++) {
    const raw = rawLines[ln]!;
    if (!raw.trim()) continue;
    const dir = lineDirection(raw);
    const got = extractLineHex(raw);
    if (!got) continue;
    if ('error' in got) {
      // The line is reported, not decoded: a response after it is not paired with an earlier command.
      out.push({ kind: dir ?? 'command', raw: raw.trim(), error: `Line ${ln + 1}, ${got.error}`, line: ln + 1, offset: got.offset });
      lastCmdIns = undefined;
      continue;
    }
    const hex = got.hex;
    const prev = out.length ? out[out.length - 1]!.kind : null;
    let kind: Dir;
    let note: string | undefined;
    if (dir) {
      kind = dir;
    } else {
      const looksSw = /^(9000|6[1-9A-F]..)$/.test(hex.slice(-4));
      const cmd = decodeCommand(hex);
      const plausibleCmd = !cmd.error;
      if (looksSw && prev === 'command') kind = 'response';
      else if (plausibleCmd && looksSw) { kind = 'command'; note = `No direction marker: read as a command, but it could also be a response ending in SW ${hex.slice(-4)}`; }
      else if (plausibleCmd) kind = 'command';
      else if (looksSw) kind = 'response';
      else kind = 'command';
    }
    let line: ApduLine;
    if (kind === 'command') {
      line = decodeCommand(hex);
      lastCmdIns = line.ins;
    } else {
      line = decodeResponse(hex, lastCmdIns);
      lastCmdIns = undefined;
    }
    if (note) line.note = note;
    out.push(line);
  }
  return out;
}

/**
 * Default sample for the APDU tool, a contactless (PPSE) selection: SELECT
 * PPSE, SELECT the Visa AID, GET PROCESSING OPTIONS (empty PDOL data, Le 00).
 * Every BER length is consistent and the AFL is valid (EMV 4.4 Book 3 §10.2:
 * SFI 1–30, first record ≥ 1, last ≥ first, offline-authentication records ≤
 * records in the range): SFI 1 record 1; SFI 2 records 1–2, one used for
 * offline data authentication; SFI 3 records 1–2.
 */
export const APDU_SAMPLE = `# Contactless example: select the PPSE, select the Visa AID, get processing options
>> 00A404000E325041592E5359532E444446303100
<< 6F2E840E325041592E5359532E4444463031A51CBF0C1961174F07A00000000310105009564953412043415244870101 9000
>> 00A4040007A000000003101000
<< 6F198407A0000000031010A50E5009564953412043415244870101 9000
>> 80A8000002830000
<< 771282024000940C080101001001020118010200 9000`;
