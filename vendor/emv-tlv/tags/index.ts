/**
 * `emv-tlv/tags`: the EMV tag dictionary and `emvDictionary`, which plugs it
 * into the parser: `parseTlv(hex, { dictionary: emvDictionary })` names every
 * known tag, decodes values (dates, amounts, country and currency codes,
 * PAN, Track 2, AFL, CVM List, CVM Results, bitmaps) and adds a `warning`
 * when a value breaks the rules of its tag.
 */
import { hexToBytes, normalizeHex } from '../hex.js';
import { parseTlv, encodeLength, type TlvDictionary, type TlvNode } from '../tlv.js';
import { decodeAfl, decodeCvmList, decodeCvmResults, decodeBits, type FieldDecode, type BitmapEntry } from '../decoders/index.js';
import { lookupTag, type TagDef } from './data.js';
import { countryName, currencyCode, currencyExponent, transactionTypeName } from './codes.js';

export { EMV_TAGS, CONSTRUCTED_TAGS, lookupTag, UNIQUE_TAGS, type TagDef } from './data.js';
export { COUNTRY_N, CURRENCY_N, TRANSACTION_TYPE, countryName, currencyCode, currencyExponent, transactionTypeName } from './codes.js';
export type { BitDef, EnumDef, BitmapEntry } from '../decoders/index.js';

type Node = TlvNode<TagDef>;

const DIGITS = /^[0-9]+$/;
/** A 3-digit ISO numeric code in 2 bytes of BCD: the first nibble must be 0 (n3 right-justified, EMV Book 3 §4.3). */
const NUMERIC_CODE = /^0\d{3}$/;

/**
 * The dictionary length rule: exact ("5", "1 or 3") or a range ("5-16").
 * null for "var" (no fixed rule; structured decoders check those).
 */
function lengthRule(def: TagDef): { ok: (n: number) => boolean; text: string } | null {
  const l = def.length;
  if (!l) return null;
  if (/^\d+( or \d+)*$/.test(l)) {
    const set = l.split(' or ').map((x) => parseInt(x, 10));
    return { ok: (n) => set.includes(n), text: `${l} byte${l === '1' ? '' : 's'}` };
  }
  const r = l.match(/^(\d+)-(\d+)$/);
  if (r) {
    const lo = parseInt(r[1]!, 10), hi = parseInt(r[2]!, 10);
    return { ok: (n) => n >= lo && n <= hi, text: `${lo} to ${hi} bytes` };
  }
  return null;
}

function daysInMonth(yy: number, mm: number): number {
  if (mm === 2) return yy % 4 === 0 ? 29 : 28;
  return [4, 6, 9, 11].includes(mm) ? 30 : 31;
}

function warn(node: Node, msg: string): void {
  node.warning = node.warning ? `${node.warning}; ${msg}` : msg;
}

function applyField(node: Node, f: FieldDecode): void {
  if (f.summary) node.decoded = f.summary;
  if (f.details.length) node.details = f.details;
  for (const p of f.problems) warn(node, p);
}

function decodeValue(node: Node): void {
  const def = node.def;
  if (!def || node.constructed) return;
  const hex = node.valueHex;

  const rule = lengthRule(def);
  if (rule && !rule.ok(node.length)) {
    warn(node, node.length === 0
      ? `Empty value: tag ${def.tag} needs ${rule.text}`
      : `Length ${node.length} is not valid for tag ${def.tag} (expected ${rule.text})`);
  }
  if (!hex) {
    // Lists that cannot be empty.
    if (def.render === 'afl' || def.render === 'cvm_list' || def.tag === '57' || def.tag === '5A') warn(node, `Empty value: tag ${def.tag} cannot be empty`);
    return;
  }
  const bytes = hexToBytes(hex);

  switch (def.render) {
    case 'date_yymmdd': {
      const yy = parseInt(hex.slice(0, 2), 10), mm = parseInt(hex.slice(2, 4), 10), dd = parseInt(hex.slice(4, 6), 10);
      if (hex.length !== 6 || !DIGITS.test(hex) || mm < 1 || mm > 12 || dd < 1 || dd > daysInMonth(yy, mm)) {
        warn(node, `Not a valid YYMMDD date: ${hex}`);
      } else if (yy < 50) {
        node.decoded = `20${hex.slice(0, 2)}-${hex.slice(2, 4)}-${hex.slice(4, 6)}`;
      } else {
        node.decoded = `${hex.slice(0, 2)}-${hex.slice(2, 4)}-${hex.slice(4, 6)} (YY-MM-DD; the century is not encoded)`;
      }
      break;
    }
    case 'time_hhmmss': {
      const hh = parseInt(hex.slice(0, 2), 10), mi = parseInt(hex.slice(2, 4), 10), ss = parseInt(hex.slice(4, 6), 10);
      if (hex.length !== 6 || !DIGITS.test(hex) || hh > 23 || mi > 59 || ss > 59) warn(node, `Not a valid HHMMSS time: ${hex}`);
      else node.decoded = `${hex.slice(0, 2)}:${hex.slice(2, 4)}:${hex.slice(4, 6)}`;
      break;
    }
    case 'amount': {
      if (!DIGITS.test(hex)) warn(node, 'Not a valid numeric (BCD) amount');
      else node.decoded = `${BigInt(hex).toString()} minor units (decimal places depend on the currency)`;
      break;
    }
    case 'country_n':
    case 'currency_n': {
      const what = def.render === 'country_n' ? 'country' : 'currency';
      if (!DIGITS.test(hex)) { warn(node, `Not a valid numeric (BCD) ${what} code`); break; }
      if (!NUMERIC_CODE.test(hex)) { warn(node, `Not a valid 3-digit ${what} code: ${hex} (n3 in 2 bytes starts with a 0 digit)`); break; }
      const c = hex.slice(1);
      const name = what === 'country' ? countryName(c) : currencyCode(c);
      node.decoded = name ? `${c} (${name})` : `${c} (not in this tool's code list)`;
      break;
    }
    case 'numeric': {
      if (def.tag === '5A') {
        // cn: digits, right-padded with F; a PAN has at most 19 digits (ISO/IEC 7812-1, EMV Book 3 Annex A).
        const m = hex.match(/^([0-9]+)(F*)$/);
        if (!m) warn(node, 'Not a valid compressed-numeric PAN (digits, then F padding only)');
        else if (m[1]!.length > 19) warn(node, `PAN has ${m[1]!.length} digits; at most 19 are allowed`);
        else node.decoded = m[1]!;
      } else if (def.tag === '9C' && DIGITS.test(hex)) {
        // Transaction type: the first two digits of the ISO 8583 processing code (EMV 4.4 Book 3 Annex A).
        node.decoded = `${hex} (${transactionTypeName(hex) ?? 'not in this list; network-specific'})`;
      } else if (DIGITS.test(hex)) node.decoded = hex;
      else warn(node, 'Not a valid numeric (BCD) value');
      break;
    }
    case 'ascii': {
      node.decoded = Array.from(bytes).map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join('');
      break;
    }
    case 'afl': applyField(node, decodeAfl(bytes)); break;
    case 'cvm_list': applyField(node, decodeCvmList(bytes)); break;
    case 'cvm_results': applyField(node, decodeCvmResults(bytes)); break;
  }

  if (def.tag === '57') {
    // PAN (up to 19 digits) D YYMM service-code(3) discretionary, F-padded to a whole byte (EMV Book 3 Annex A; ISO/IEC 7813 track 2).
    const m = hex.match(/^(\d{1,19})D(\d{2})(\d{2})(\d{3})(\d*)F?$/);
    if (!m) warn(node, 'Track 2 data is incomplete or malformed (expected PAN, D, YYMM, 3-digit service code, discretionary data)');
    else if (Number(m[3]) < 1 || Number(m[3]) > 12) warn(node, `Track 2 expiry ${m[2]}${m[3]} has month ${m[3]}, not 01–12`);
    else node.decoded = `PAN ${m[1]} · expiry ${m[2]}${m[3]} · service ${m[4]}${m[5] ? ` · discretionary ${m[5]}` : ''}`;
  }

  // Bitmap expansion: named bits, enumerated fields, then any set bit that is not named.
  if ((def.bits && def.bits.length) || (def.enums && def.enums.length)) {
    node.bitmap = decodeBits(bytes, def);
  }
}

function flatten(nodes: Node[], out: Node[] = []): Node[] {
  for (const n of nodes) { out.push(n); if (n.children) flatten(n.children, out); }
  return out;
}

function formatMinor(minor: bigint, exp: number): string {
  if (exp === 0) return minor.toString();
  const s = minor.toString().padStart(exp + 1, '0');
  return `${s.slice(0, -exp)}.${s.slice(-exp)}`;
}

/**
 * Interpretations that need another data object from the same input:
 *  - amounts (9F02 / 9F03) get a decimal point only when the transaction
 *    currency (5F2A) is present, unambiguous and its exponent is known;
 *  - CVM List amounts X and Y use the application currency (9F42) the same way;
 *  - Application Preferred Name (9F12) is decoded with the ISO/IEC 8859 part
 *    named by the Issuer Code Table Index (9F11) when present.
 */
function annotateContext(nodes: Node[]): void {
  const all = flatten(nodes);
  const currencies = new Set(all.filter((n) => n.tag === '5F2A' && NUMERIC_CODE.test(n.valueHex)).map((n) => n.valueHex.slice(1)));
  if (currencies.size === 1) {
    const cur = [...currencies][0]!;
    const exp = currencyExponent(cur);
    const code = currencyCode(cur);
    if (exp !== undefined && code) {
      for (const n of all) {
        if (n.def?.render === 'amount' && !n.constructed && DIGITS.test(n.valueHex)) {
          const minor = BigInt(n.valueHex);
          n.decoded = `${formatMinor(minor, exp)} ${code} (minor units: ${minor.toString()})`;
        }
      }
    }
  }
  const appCurrencies = new Set(all.filter((n) => n.tag === '9F42' && NUMERIC_CODE.test(n.valueHex)).map((n) => n.valueHex.slice(1)));
  if (appCurrencies.size === 1) {
    const cur = [...appCurrencies][0]!;
    const exp = currencyExponent(cur);
    const code = currencyCode(cur);
    if (exp !== undefined && code) {
      for (const n of all) {
        if (n.tag !== '8E' || !n.details || n.length < 8) continue;
        const b = hexToBytes(n.valueHex);
        const amt = (at: number) => BigInt(((b[at]! << 24) >>> 0) + (b[at + 1]! << 16) + (b[at + 2]! << 8) + b[at + 3]!);
        n.details = n.details.map((d) => d.startsWith('Amount X:') ? `Amount X: ${formatMinor(amt(0), exp)} ${code} (from 9F42)`
          : d.startsWith('Amount Y:') ? `Amount Y: ${formatMinor(amt(4), exp)} ${code} (from 9F42)` : d);
      }
    }
  }
  const tables = new Set(all.filter((n) => n.tag === '9F11' && n.length === 1 && DIGITS.test(n.valueHex)).map((n) => parseInt(n.valueHex, 10)));
  for (const n of all) {
    if (n.tag !== '9F12' || !n.valueHex) continue;
    const bytes = hexToBytes(n.valueHex);
    if (!Array.from(bytes).some((b) => b >= 0x80)) continue;
    const part = tables.size === 1 ? [...tables][0]! : undefined;
    let done = false;
    if (part !== undefined && part >= 1 && part <= 10) {
      try {
        n.decoded = `${new TextDecoder(`iso-8859-${part}`).decode(bytes)} (ISO/IEC 8859-${part}, from tag 9F11)`;
        done = true;
      } catch { /* this runtime has no decoder for that part */ }
    }
    if (!done) warn(n, 'Contains non-ASCII bytes; they are shown as "." because no usable Issuer Code Table Index (9F11) is in this input');
  }
}

/** The EMV dictionary for `parseTlv(hex, { dictionary: emvDictionary })` and `parseDol`. */
export const emvDictionary: TlvDictionary<TagDef> = {
  lookup: lookupTag,
  decode: decodeValue,
  annotate: annotateContext,
};

/**
 * Decode a bare value of a known tag, with the EMV dictionary.
 * Returns null for empty input; malformed hex is an error, not a guess.
 */
export function decodeTagValue(tag: string, valueInput: string): { node?: Node; error?: string } | null {
  const hex = normalizeHex(valueInput).toUpperCase();
  if (!hex) return null;
  try { hexToBytes(valueInput); } catch (e) { return { error: (e as Error).message }; }
  const r = parseTlv(tag + encodeLength(hex.length / 2) + hex, { dictionary: emvDictionary });
  return { node: r.nodes[0], error: r.error };
}

/**
 * Expand the value of a bitmap tag (82, 95, 9B, 9F07, 9F27, 9F33, 9F40, 9F66,
 * 9F6C) with the dictionary's bit map. Undefined when the tag has no bit map.
 * Throws an EmvError on malformed hex.
 */
export function decodeBitmap(tag: string, value: string | Uint8Array): BitmapEntry[] | undefined {
  const def = lookupTag(tag);
  if (!def || (!def.bits?.length && !def.enums?.length)) return undefined;
  return decodeBits(value, def);
}
