/**
 * CPS personalization file extraction. Ported from the idnteq.net emvtools
 * "CPS Parser" (extract between ASCII delimiters, then formatCpsDataAsHex).
 *
 * File layout read here (a bureau CPS output format, not a public standard):
 *   … start delimiter (default `#SMC#1[`) | 6 ASCII decimal digits = length |
 *   <length> bytes of binary CPS data | end delimiter (default `#END#`) | …
 * The end delimiter must follow the declared payload directly: the length
 * field decides where the payload ends, and the delimiter confirms it.
 *
 * Binary CPS data, one block per application:
 *   header (10 bytes) | key ID (8 bytes) | application data length (2 bytes) |
 *   application data: AID TLV (tag 84), then DGIs each preceded by an 8802
 *   marker (8802 | DGI id (2) | length | data), and a 12-byte trailer.
 * Every child field must fit inside its application, before the trailer; a
 * length that does not is reported and the application's fields after it
 * are not decoded.
 *
 * Differences from the old tool: the delimiters are searched in the raw bytes
 * (the old tool decoded the whole file as UTF-8 first, which shifts offsets
 * when binary bytes precede the start delimiter); a DGI length byte FF is read
 * as the CPS three-byte extended length; bytes between DGIs that are not an
 * 8802 marker are reported instead of skipped silently.
 */
import { bytesToHex } from './hex';
import { EmvError } from './errors';

export const CPS_DEFAULT_START = '#SMC#1[';
export const CPS_DEFAULT_END = '#END#';

/** Byte-wise search for an ASCII string (latin-1: one character = one byte). */
function indexOfAscii(hay: Uint8Array, needle: string, from = 0): number {
  const n = Array.from(needle, (c) => c.charCodeAt(0) & 0xff);
  if (!n.length) return -1;
  outer: for (let i = from; i + n.length <= hay.length; i++) {
    for (let j = 0; j < n.length; j++) if (hay[i + j] !== n[j]) continue outer;
    return i;
  }
  return -1;
}

export interface CpsExtract {
  binary: Uint8Array;
  /** byte offset of the binary data in the file. */
  offset: number;
  length: number;
}

/** Find the CPS block between the delimiters and return its binary data. Throws with a plain message. */
export function extractCps(file: Uint8Array, startDelim = CPS_DEFAULT_START, endDelim = CPS_DEFAULT_END): CpsExtract {
  const s = startDelim || CPS_DEFAULT_START;
  const e = endDelim || CPS_DEFAULT_END;
  const start = indexOfAscii(file, s);
  if (start < 0) throw new EmvError('cps.noStart', `Start delimiter "${s}" not found in the file.`, { delim: s });
  const lenPos = start + s.length;
  if (indexOfAscii(file, e, lenPos) < 0) throw new EmvError('cps.noEnd', `End delimiter "${e}" not found after the start delimiter.`, { delim: e });
  if (lenPos + 6 > file.length) throw new EmvError('cps.noLength', 'The file ends before the 6-digit length field.');
  const lenStr = String.fromCharCode(...file.slice(lenPos, lenPos + 6));
  if (!/^\d{6}$/.test(lenStr)) throw new EmvError('cps.badLength', `Invalid length field "${lenStr}": expected 6 decimal digits after the start delimiter.`, { field: lenStr });
  const length = parseInt(lenStr, 10);
  const offset = lenPos + 6;
  const endAt = offset + length;
  if (endAt > file.length) throw new EmvError('cps.lengthShort', `Binary data length mismatch: the length field says ${length} bytes, the file has ${file.length - offset} after it.`, { length, has: file.length - offset });
  if (indexOfAscii(file.subarray(endAt, endAt + e.length), e) !== 0) {
    const first = indexOfAscii(file, e, offset);
    const firstNote = first >= 0 ? ` The first "${e}" is at byte ${first}, which would make the data ${first - offset} bytes.` : '';
    throw new Error(`Binary data length mismatch: the length field says ${length} bytes, but the end delimiter "${e}" does not follow them at byte ${endAt}.${firstNote}`);
  }
  return { binary: file.slice(offset, endAt), offset, length };
}

export interface CpsDgi {
  dgi: string;
  length: number;
  /** the length field as it is in the file (1 byte, or FF + 2 bytes). */
  lengthHex: string;
  dataHex: string;
  /** offset of the 8802 marker in the binary data. */
  offset: number;
  error?: string;
}
export interface CpsApp {
  index: number;
  offset: number;
  headerHex: string;
  keyIdHex: string;
  appLength: number;
  aidHex?: string;
  dgis: CpsDgi[];
  /** bytes inside the application data that are not an AID, an 8802 DGI or the trailer. */
  unparsed: { offset: number; hex: string }[];
  trailerHex?: string;
  problems: string[];
}
export interface CpsParse { apps: CpsApp[]; problems: string[] }

/** Split the binary CPS data into applications and their 8802-marked DGIs. */
export function parseCpsData(bin: Uint8Array): CpsParse {
  const apps: CpsApp[] = [];
  const problems: string[] = [];
  let off = 0;
  while (off < bin.length) {
    if (off + 20 > bin.length) {
      problems.push(`${bin.length - off} byte(s) left at offset ${off}, too few for an application header (10 + 8 + 2 bytes): ${bytesToHex(bin.slice(off))}`);
      break;
    }
    const app: CpsApp = {
      index: apps.length + 1, offset: off,
      headerHex: bytesToHex(bin.slice(off, off + 10)),
      keyIdHex: bytesToHex(bin.slice(off + 10, off + 18)),
      appLength: (bin[off + 18]! << 8) | bin[off + 19]!,
      dgis: [], unparsed: [], problems: [],
    };
    apps.push(app);
    const dataStart = off + 20;
    const dataEnd = dataStart + app.appLength;
    off = dataEnd;
    if (dataEnd > bin.length) {
      app.problems.push(`Application data length is ${app.appLength} bytes; only ${bin.length - dataStart} remain in the file. The application is not decoded.`);
      continue;
    }
    if (app.appLength < 12) {
      app.problems.push(`Application data length is ${app.appLength} bytes, shorter than the 12-byte trailer. The application is not decoded.`);
      continue;
    }
    const trailerStart = dataEnd - 12;
    app.trailerHex = bytesToHex(bin.slice(trailerStart, dataEnd));
    let p = dataStart;
    if (bin[p] === 0x84 && p + 1 < trailerStart) {
      const l = bin[p + 1]!;
      if (p + 2 + l > trailerStart) {
        app.problems.push(`The AID length (${l}) runs ${p + 2 + l - trailerStart} byte(s) past the application data, into the 12-byte trailer or beyond. The application data is not decoded further.`);
        app.unparsed.push({ offset: p, hex: bytesToHex(bin.slice(p, trailerStart)) });
        continue;
      }
      if (l < 5 || l > 16) app.problems.push(`The AID is ${l} bytes; an AID is 5 to 16 bytes (ISO/IEC 7816-5).`);
      app.aidHex = bytesToHex(bin.slice(p + 2, p + 2 + l));
      p += 2 + l;
    } else {
      app.problems.push('The application data does not start with an AID (tag 84).');
    }
    let junkFrom = -1;
    const flushJunk = (to: number) => {
      if (junkFrom >= 0) { app.unparsed.push({ offset: junkFrom, hex: bytesToHex(bin.slice(junkFrom, to)) }); junkFrom = -1; }
    };
    while (p < trailerStart) {
      if (bin[p] === 0x88 && bin[p + 1] === 0x02 && p + 5 <= trailerStart) {
        flushJunk(p);
        const dgi = bytesToHex(bin.slice(p + 2, p + 4));
        let len = bin[p + 4]!;
        let ds = p + 5;
        if (len === 0xff) {
          if (p + 7 > trailerStart) {
            app.problems.push(`DGI ${dgi} at offset ${p}: the extended length (FF + 2 bytes) runs into the 12-byte trailer. The application data is not decoded further.`);
            junkFrom = p;
            break;
          }
          len = (bin[p + 5]! << 8) | bin[p + 6]!;
          ds = p + 7;
        }
        if (ds + len > trailerStart) {
          const entry: CpsDgi = { dgi, length: len, lengthHex: bytesToHex(bin.slice(p + 4, ds)), dataHex: bytesToHex(bin.slice(ds, trailerStart)), offset: p,
            error: `Declared ${len} bytes; the data would run ${ds + len - trailerStart} byte(s) into the 12-byte trailer or past the application.` };
          app.dgis.push(entry);
          app.problems.push(`DGI ${dgi} at offset ${p}: ${entry.error} The application data is not decoded further.`);
          p = trailerStart;
          break;
        }
        app.dgis.push({ dgi, length: len, lengthHex: bytesToHex(bin.slice(p + 4, ds)), dataHex: bytesToHex(bin.slice(ds, ds + len)), offset: p });
        p = ds + len;
      } else {
        if (junkFrom < 0) junkFrom = p;
        p++;
      }
    }
    flushJunk(trailerStart);
  }
  return { apps, problems };
}

/**
 * Annotated hex dump of the binary CPS data, one line per field, in the
 * layout of the old tool's output (for copying into the hex inspector or a
 * ticket).
 */
export function formatCpsDump(bin: Uint8Array, parsed = parseCpsData(bin)): string {
  const sp = (h: string) => h.replace(/(..)(?=.)/g, '$1 ');
  const lines = [`// CPS data, ${bin.length} bytes, ${parsed.apps.length} application(s)`, ''];
  for (const a of parsed.apps) {
    lines.push(`// ===== Application ${a.index} (offset ${a.offset}) =====`);
    lines.push('// Header (10 bytes):', sp(a.headerHex), '');
    lines.push('// Key ID (8 bytes):', sp(a.keyIdHex), '');
    lines.push(`// Application data length: ${a.appLength} bytes`, sp(a.appLength.toString(16).padStart(4, '0').toUpperCase()), '');
    if (a.aidHex !== undefined) lines.push('// AID TLV:', sp('84' + (a.aidHex.length / 2).toString(16).padStart(2, '0').toUpperCase() + a.aidHex), '');
    a.dgis.forEach((d, i) => {
      // the length field as written in the file, so the dump reproduces the bytes (an FF-extended short length stays FF 00 nn)
      lines.push(`// DGI ${i + 1} (DGI ${d.dgi}, length ${d.length}):`, sp(('8802' + d.dgi + d.lengthHex + d.dataHex).toUpperCase()), '');
    });
    for (const u of a.unparsed) lines.push(`// Unparsed bytes at offset ${u.offset}:`, sp(u.hex), '');
    if (a.trailerHex) lines.push('// Trailer (12 bytes):', sp(a.trailerHex), '');
  }
  for (const p of parsed.problems) lines.push(`// ${p}`);
  return lines.join('\n');
}
