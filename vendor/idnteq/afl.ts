/**
 * AFL decoding and assembly of the static data to be authenticated.
 *
 * Inputs: the GET PROCESSING OPTIONS response (format 1 '80', format 2 '77',
 * or the AFL alone) and the READ RECORD responses (an APDU log, or one record
 * per line in AFL order).
 *
 * Spec references (EMV 4.4):
 *  - Book 3 §6.5.8: GPO response, format 1 ('80': AIP then AFL, no tags) and
 *    format 2 ('77' template holding '82' AIP and '94' AFL).
 *  - Book 3 §10.2 (Read Application Data): the AFL is a list of 4-byte
 *    entries. Byte 1 bits 8–4 = SFI, bits 3–1 = 000; byte 2 = first record
 *    number (not 0); byte 3 = last record number (≥ first); byte 4 = number of
 *    records, starting with the first, used for offline data authentication.
 *    The terminal reads the records entry by entry, in record-number order.
 *  - Book 3 §6.5.11: READ RECORD, P1 = record number, P2 = (SFI << 3) | 100b.
 *  - Book 3 §10.3 (Offline Data Authentication): the static data to be
 *    authenticated is the concatenation, in AFL order, of the records listed
 *    for offline authentication. SFI 1–10: the record template tag '70' and
 *    its length are excluded. SFI 11–30: the whole data field of the READ
 *    RECORD response is included, tag and length too. A record listed for
 *    offline authentication that is not coded as a '70' template makes offline
 *    data authentication fail. Then, if the Static Data Authentication Tag List
 *    ('9F4A') is present, it shall contain only the AIP tag '82', and the AIP
 *    value (without tag and length) is appended.
 *
 * Nothing is repaired or guessed: an AFL entry that breaks a rule is reported,
 * and the static data is assembled only when every listed record is present
 * and well formed.
 */
import { bytesToHex, hexToBytes } from './hex';
import { parseTlv, tlvIsClean, type TlvNode } from './tlv';
import { decodeApduLog } from './apdu';
import { sha1Sync } from './sha1';
import { EmvError } from './errors';

export type GpoReadAs = 'auto' | 'gpo' | 'afl';

export interface ParsedGpo {
  /** 1 = format 1 ('80'), 2 = format 2 ('77'), 'afl' = the AFL alone. */
  format: 1 | 2 | 'afl';
  aip?: string;
  afl: string;
  sw?: string;
}

export interface AflEntry {
  /** 1-based entry number. */
  index: number;
  raw: string;
  sfi: number;
  first: number;
  last: number;
  odaCount: number;
  errors: string[];
}

export interface RecordIn {
  sfi?: number;
  record?: number;
  /** data field of the response, without SW1 SW2. */
  dataHex: string;
  sw?: string;
  /** where it came from, e.g. "line 3" or "APDU 6". */
  source: string;
}

export interface RecordRead {
  sfi: number;
  record: number;
  /** AFL entry number (1-based). */
  entry: number;
  oda: boolean;
  /** READ RECORD command the terminal sends (Le = 00). */
  command: string;
  found?: RecordIn;
  /** bytes this record adds to the static data. */
  includedHex?: string;
  /** offset of includedHex inside the static data. */
  staticOffset?: number;
  rule?: string;
  error?: string;
  warning?: string;
}

export interface AflReport {
  gpo?: ParsedGpo;
  gpoNote?: string;
  entries: AflEntry[];
  reads: RecordRead[];
  recordMode?: 'log' | 'lines';
  /** value of 9F4A, if found in a record the terminal reads. */
  tagList?: { valueHex: string; source: string };
  aipAppended?: string;
  staticDataHex?: string;
  sha1?: string;
  /** problems that stop the static data from being assembled. */
  errors: string[];
  notes: string[];
}

const h2 = (n: number) => n.toString(16).toUpperCase().padStart(2, '0');

/** Read a single-byte tag and its BER length at `i`. */
function readHeader(b: Uint8Array, i: number): { tag: number; len: number; hdr: number } | null {
  if (i + 1 >= b.length) return null;
  const tag = b[i]!;
  const l0 = b[i + 1]!;
  if (l0 < 0x80) return { tag, len: l0, hdr: 2 };
  if (l0 === 0x81 && i + 2 < b.length) return { tag, len: b[i + 2]!, hdr: 3 };
  if (l0 === 0x82 && i + 3 < b.length) return { tag, len: (b[i + 2]! << 8) | b[i + 3]!, hdr: 4 };
  return null;
}

/**
 * Split a response into one TLV object and the optional SW1 SW2 after it.
 * Returns null when the object does not end exactly at the end, or 2 bytes
 * before it.
 */
function splitObjectAndSw(b: Uint8Array): { obj: Uint8Array; sw?: string; hdr: number; len: number } | { why: string } {
  const h = readHeader(b, 0);
  if (!h) return { why: 'the length after the tag is missing or not a valid BER length (1 to 3 bytes)' };
  const total = h.hdr + h.len;
  if (total === b.length) return { obj: b, hdr: h.hdr, len: h.len };
  if (total + 2 === b.length) return { obj: b.slice(0, total), sw: bytesToHex(b.slice(total)), hdr: h.hdr, len: h.len };
  return { why: `the length says ${h.len} value bytes, so the object is ${total} bytes, but the input has ${b.length} bytes (expected ${total}, or ${total + 2} with SW1 SW2)` };
}

/** Parse a GPO response (format 1 or 2, optional trailing SW) or a bare AFL. Throws with a reason. */
export function parseGpoInput(input: string, readAs: GpoReadAs = 'auto'): ParsedGpo {
  const b = hexToBytes(input);
  if (!b.length) throw new EmvError('afl.empty', 'No GPO response or AFL entered.');
  const asGpo = readAs === 'gpo' || (readAs === 'auto' && (b[0] === 0x80 || b[0] === 0x77));
  if (!asGpo) {
    if (b.length % 4 !== 0) throw new EmvError('afl.notMultiple', `An AFL is a list of 4-byte entries; ${b.length} bytes is not a multiple of 4 (Book 3 §10.2).`, { n: b.length });
    return { format: 'afl', afl: bytesToHex(b) };
  }
  if (b[0] !== 0x80 && b[0] !== 0x77) throw new Error(`A GPO response starts with 80 (format 1) or 77 (format 2), not ${h2(b[0]!)}.`);
  const s = splitObjectAndSw(b);
  if ('why' in s) throw new Error(`Not a complete GPO response: ${s.why}.${b[0] === 0x80 ? ' If this is an AFL whose first entry is SFI 16 (byte 80), choose "AFL only".' : ''}`);
  if (s.sw && s.sw !== '9000') throw new Error(`The GPO response ends with SW ${s.sw}, not 9000.`);
  const value = s.obj.slice(s.hdr);
  if (b[0] === 0x80) {
    // Format 1: AIP (2 bytes) followed by the AFL, no tags (Book 3 §6.5.8).
    if (value.length < 6) throw new Error(`Format 1 holds the AIP (2 bytes) and at least one AFL entry (4 bytes); this one has ${value.length} bytes.`);
    if ((value.length - 2) % 4 !== 0) throw new Error(`Format 1: after the 2-byte AIP, ${value.length - 2} bytes remain, which is not a whole number of 4-byte AFL entries.`);
    return { format: 1, aip: bytesToHex(value.slice(0, 2)), afl: bytesToHex(value.slice(2)), sw: s.sw };
  }
  // Format 2: a '77' template with '82' AIP and '94' AFL among other objects.
  const tlv = parseTlv(bytesToHex(value));
  if (!tlvIsClean(tlv)) throw new Error(`Format 2: the 77 template does not parse as BER-TLV (${tlv.error ?? 'a data object inside it is malformed'}).`);
  const aip = tlv.nodes.find((n) => n.tag === '82');
  const afl = tlv.nodes.find((n) => n.tag === '94');
  if (!aip) throw new Error('Format 2: the 77 template has no AIP (tag 82).');
  if (aip.length !== 2) throw new Error(`Format 2: the AIP (82) is ${aip.length} bytes; it is 2 bytes.`);
  if (!afl) throw new Error('Format 2: the 77 template has no AFL (tag 94).');
  if (afl.length === 0 || afl.length % 4 !== 0) throw new Error(`Format 2: the AFL (94) is ${afl.length} bytes; it must be a non-empty multiple of 4.`);
  return { format: 2, aip: aip.valueHex, afl: afl.valueHex, sw: s.sw };
}

/** Decode the AFL entry by entry, with the Book 3 §10.2 checks. */
export function parseAfl(aflHex: string): AflEntry[] {
  const b = hexToBytes(aflHex);
  if (b.length === 0 || b.length % 4 !== 0) throw new EmvError('afl.length', `An AFL is a non-empty list of 4-byte entries; got ${b.length} bytes.`, { n: b.length });
  const out: AflEntry[] = [];
  for (let i = 0; i < b.length; i += 4) {
    const [b1, first, last, oda] = [b[i]!, b[i + 1]!, b[i + 2]!, b[i + 3]!];
    const sfi = b1 >> 3;
    const errors: string[] = [];
    if (b1 & 0x07) errors.push(`byte 1 is ${h2(b1)}: bits 3–1 must be 000`);
    if (sfi < 1 || sfi > 30) errors.push(`SFI ${sfi}: the AFL may only reference SFI 1 to 30`);
    if (first === 0) errors.push('first record number is 0; records are numbered from 1');
    if (last < first) errors.push(`last record (${last}) is lower than the first (${first})`);
    else if (oda > last - first + 1) errors.push(`${oda} records for offline authentication, but the entry covers only ${last - first + 1}`);
    out.push({ index: i / 4 + 1, raw: bytesToHex(b.slice(i, i + 4)), sfi, first, last, odaCount: oda, errors });
  }
  return out;
}

/** READ RECORD command for an SFI and record (Book 3 §6.5.11). */
export const readRecordCommand = (sfi: number, record: number) => `00B2${h2(record)}${h2((sfi << 3) | 4)}00`;

/**
 * Parse the READ RECORD input. If it contains READ RECORD commands it is read
 * as an APDU log (each response belongs to the command before it, and the GPO
 * response is picked up too); otherwise each non-empty line is one record.
 */
export function parseRecordInput(text: string): { mode: 'log' | 'lines'; records: RecordIn[]; gpoHex?: string; errors: string[]; notes: string[] } {
  const errors: string[] = [];
  const notes: string[] = [];
  const records: RecordIn[] = [];
  const apdus = decodeApduLog(text);
  const isLog = apdus.some((a) => a.kind === 'command' && a.cla === '00' && a.ins === 'B2');
  if (isLog) {
    let gpoHex: string | undefined;
    let pending: { ins?: string; p1?: string; p2?: string } | null = null;
    apdus.forEach((a, k) => {
      const where = `APDU ${k + 1}`;
      if (a.error) { notes.push(`${where} skipped: ${a.error}`); pending = null; return; }
      if (a.kind === 'command') { pending = a; return; }
      const cmd = pending;
      pending = null;
      if (!cmd) { notes.push(`${where}: a response with no command before it; ignored.`); return; }
      if (cmd.ins === 'A8') { gpoHex = (a.data ?? '') + (a.sw ?? ''); return; }
      if (cmd.ins !== 'B2') return;
      const p1 = parseInt(cmd.p1!, 16), p2 = parseInt(cmd.p2!, 16);
      if ((p2 & 7) !== 4) { notes.push(`${where}: READ RECORD with P2 ${cmd.p2} does not address a record number in an SFI (P2 bits 3–1 = 100); ignored.`); return; }
      records.push({ sfi: p2 >> 3, record: p1, dataHex: a.data ?? '', sw: a.sw, source: where });
    });
    return { mode: 'log', records, gpoHex, errors, notes };
  }
  text.split(/\r?\n/).forEach((line, k) => {
    if (!line.trim()) return;
    const where = `line ${k + 1}`;
    let b: Uint8Array;
    try { b = hexToBytes(line); } catch (e) { errors.push(`${where}: ${(e as Error).message}`); return; }
    if (b[0] !== 0x70) { records.push({ dataHex: bytesToHex(b), source: where }); return; }
    const s = splitObjectAndSw(b);
    if ('why' in s) { errors.push(`${where}: ${s.why}.`); return; }
    records.push({ dataHex: bytesToHex(s.obj), sw: s.sw, source: where });
  });
  return { mode: 'lines', records, errors, notes };
}

function findTag(nodes: TlvNode[], tag: string): TlvNode | undefined {
  for (const n of nodes) {
    if (n.tag === tag) return n;
    if (n.children) { const f = findTag(n.children, tag); if (f) return f; }
  }
  return undefined;
}

/** Decode the AFL, match the records and assemble the static data to be authenticated. */
export function buildStaticData(gpoInput: string, recordsInput: string, readAs: GpoReadAs = 'auto'): AflReport {
  const report: AflReport = { entries: [], reads: [], errors: [], notes: [] };
  const rec = parseRecordInput(recordsInput);
  report.recordMode = rec.mode;
  report.errors.push(...rec.errors);
  report.notes.push(...rec.notes);

  let gpoText = gpoInput;
  if (!gpoText.trim() && rec.gpoHex) {
    gpoText = rec.gpoHex;
    report.gpoNote = 'GPO response taken from the log.';
  }
  if (!gpoText.trim()) { report.errors.push('Enter the GPO response or the AFL (or include the GPO exchange in the log).'); return report; }
  try { report.gpo = parseGpoInput(gpoText, readAs); } catch (e) { report.errors.push((e as Error).message); return report; }
  report.entries = parseAfl(report.gpo.afl);
  for (const e of report.entries) for (const m of e.errors) report.errors.push(`AFL entry ${e.index} (${e.raw}): ${m}.`);
  if (report.errors.length && report.entries.some((e) => e.errors.length)) return report;

  // The records the terminal reads, in AFL order (Book 3 §10.2).
  const seen = new Set<string>();
  for (const e of report.entries) {
    for (let r = e.first; r <= e.last; r++) {
      const key = `${e.sfi}/${r}`;
      if (seen.has(key)) report.notes.push(`SFI ${e.sfi} record ${r} is listed in more than one AFL entry.`);
      seen.add(key);
      report.reads.push({ sfi: e.sfi, record: r, entry: e.index, oda: r < e.first + e.odaCount, command: readRecordCommand(e.sfi, r) });
    }
  }

  // Match the records to the reads.
  if (rec.mode === 'log') {
    const bySlot = new Map<string, RecordIn>();
    for (const r of rec.records) {
      const key = `${r.sfi}/${r.record}`;
      const prev = bySlot.get(key);
      if (prev && (prev.dataHex !== r.dataHex || prev.sw !== r.sw)) report.errors.push(`SFI ${r.sfi} record ${r.record} was read twice with different responses (${prev.source}, ${r.source}).`);
      if (!prev) bySlot.set(key, r);
      if (!seen.has(key)) report.notes.push(`${r.source}: SFI ${r.sfi} record ${r.record} is not in the AFL; not used.`);
    }
    for (const rd of report.reads) rd.found = bySlot.get(`${rd.sfi}/${rd.record}`);
  } else if (rec.records.length) {
    if (rec.records.length !== report.reads.length) {
      report.errors.push(`The AFL lists ${report.reads.length} records and the input has ${rec.records.length}, with no READ RECORD commands to say which is which. Paste the log with the commands, or exactly one record per line in AFL order.`);
    } else {
      report.notes.push('No READ RECORD commands in the input: the records are matched to the AFL in reading order, one per line.');
      report.reads.forEach((rd, k) => { rd.found = rec.records[k]; });
    }
  }

  // Each record's contribution (Book 3 §10.3).
  let staticHex = '';
  for (const rd of report.reads) {
    const f = rd.found;
    if (!f) { if (rd.oda) rd.error = 'Not in the input.'; continue; }
    if (f.sw && f.sw !== '9000') { rd.error = `The card answered SW ${f.sw}, not 9000.`; continue; }
    const b = hexToBytes(f.dataHex);
    const h = b[0] === 0x70 ? readHeader(b, 0) : null;
    const isTemplate = !!h && h.hdr + h.len === b.length;
    if (!isTemplate) {
      const why = b.length === 0 ? 'The record is empty.'
        : b[0] !== 0x70 ? `The record starts with ${h2(b[0]!)}, not 70: it is not a record template.`
        : 'The 70 template length does not match the record length.';
      if (rd.oda) rd.error = `${why} A record listed for offline authentication must be a tag 70 template; offline data authentication fails (Book 3 §10.3).`;
      else rd.warning = why;
      continue;
    }
    const inner = parseTlv(bytesToHex(b.slice(h!.hdr)));
    if (!tlvIsClean(inner)) rd.warning = `The data inside the 70 template does not parse cleanly${inner.error ? ` (${inner.error})` : ''}.`;
    if (!rd.oda) continue;
    if (rd.sfi <= 10) {
      rd.includedHex = bytesToHex(b.slice(h!.hdr));
      rd.rule = `SFI 1–10: the 70 tag and its length (${bytesToHex(b.slice(0, h!.hdr))}) are left out`;
    } else {
      rd.includedHex = bytesToHex(b);
      rd.rule = 'SFI 11–30: the whole record, 70 tag and length included';
    }
    rd.staticOffset = staticHex.length / 2;
    staticHex += rd.includedHex;
  }
  for (const rd of report.reads) if (rd.oda && rd.error) report.errors.push(`SFI ${rd.sfi} record ${rd.record} (listed for offline authentication): ${rd.error}`);

  // Static Data Authentication Tag List, from the records the terminal reads.
  for (const rd of report.reads) {
    if (!rd.found || (rd.found.sw && rd.found.sw !== '9000')) continue;
    const node = findTag(parseTlv(rd.found.dataHex).nodes, '9F4A');
    if (!node) continue;
    if (report.tagList && report.tagList.valueHex !== node.valueHex) {
      report.errors.push(`Tag 9F4A appears twice with different values (${report.tagList.source}: ${report.tagList.valueHex}, SFI ${rd.sfi} record ${rd.record}: ${node.valueHex}).`);
    } else if (!report.tagList) {
      report.tagList = { valueHex: node.valueHex, source: `SFI ${rd.sfi} record ${rd.record}` };
    }
  }
  if (report.tagList) {
    const v = report.tagList.valueHex;
    if (v === '82') {
      if (report.gpo.aip) report.aipAppended = report.gpo.aip;
      else report.errors.push('Tag 9F4A asks for the AIP to be appended, but an AFL on its own has no AIP: paste the whole GPO response.');
    } else if (v === '') {
      report.notes.push('Tag 9F4A is present but empty: nothing is appended.');
    } else {
      report.errors.push(`Tag 9F4A lists ${v}; the Static Data Authentication Tag List may contain only the AIP tag 82 (Book 3 §10.3).`);
    }
  }

  if (!report.reads.some((r) => r.oda)) report.notes.push('No record is listed for offline authentication (byte 4 of every AFL entry is 00).');
  if (!report.errors.length) {
    report.staticDataHex = staticHex + (report.aipAppended ?? '');
    report.sha1 = bytesToHex(sha1Sync(hexToBytes(report.staticDataHex)));
  }
  return report;
}

/** Sample: format 1 GPO response and a log of the READ RECORD exchanges (test card data). */
export const AFL_SAMPLE_GPO = '800E3C00080101001001020158010101 9000';
export const AFL_SAMPLE_RECORDS = `>> 00B2010C00
<< 702157134761739001010010D28122011234567800000F5F200953494C56412F414E41 9000
>> 00B2011400
<< 703F5A0847617390010100105F24032812315F25032401015F280200765F3401018C159F02069F03069F1A0295055F2A029A039C019F37049F0702FF009F4A0182 9000
>> 00B2021400
<< 70288E0E000000000000000042031E031F009F0D05DC4000A8009F0E0500100000009F0F05DC4004F800 9000
>> 00B2015C00
<< 70118F01929F3201039F4701039F49039F3704 9000`;
