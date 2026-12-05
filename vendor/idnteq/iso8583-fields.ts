/**
 * ISO 8583:1987 field definitions and wire dialects: the one table both the
 * decoder (iso8583-decode.ts) and the builder (iso8583-build.ts) read, and
 * through the builder the transaction walkthrough (iso8583.ts).
 *
 * ISO 8583 fixes the field numbers and meanings, not one wire format: every
 * network and host chooses how the MTI, numbers, lengths and bitmaps are
 * encoded. A dialect names one such choice. Field names and formats follow the
 * ISO 8583:1987 data element table (names abridged); DE 1 is the secondary
 * bitmap and DE 65 (a further bitmap) is not supported.
 */
import { currencyCode, transactionTypeName } from './codes';

export type DialectId = 'ascii' | 'asciihex' | 'bcd';
export interface Dialect {
  id: DialectId;
  label: string;
  summary: string;
  /** how the MTI, numeric fields and LL/LLL lengths are written. */
  numbers: 'ascii' | 'bcd';
  /** how each 8-byte bitmap is written: as 8 bytes, or as 16 ASCII hex characters. */
  bitmap: 'binary' | 'hex';
}
export const DIALECTS: Dialect[] = [
  { id: 'ascii', numbers: 'ascii', bitmap: 'binary', label: 'ASCII fields, binary bitmap (walkthrough)', summary: 'MTI 4 ASCII digits; binary bitmaps; numeric and text fields in ASCII; LL/LLL lengths as ASCII digits; DE 52, 55, 64, 128 binary.' },
  { id: 'asciihex', numbers: 'ascii', bitmap: 'hex', label: 'ASCII fields, hex bitmap', summary: 'As the ASCII dialect, but each bitmap is written as 16 ASCII hex characters (0–9, A–F).' },
  { id: 'bcd', numbers: 'bcd', bitmap: 'binary', label: 'BCD numeric, binary bitmap (ISO 8583:1987 binary)', summary: 'MTI 2 BCD bytes; binary bitmaps; numeric fields packed BCD; LL/LLL lengths BCD (1 / 2 bytes); track data BCD with D as separator; text ASCII; DE 52, 55, 64, 128 binary.' },
];
export const dialectOf = (id: DialectId): Dialect => DIALECTS.find((d) => d.id === id)!;

export type HeaderId = 'none' | 'bin2' | 'ascii4';
export const HEADERS: { id: HeaderId; label: string }[] = [
  { id: 'none', label: 'None (message starts with the MTI)' },
  { id: 'bin2', label: '2-byte binary length' },
  { id: 'ascii4', label: '4-digit ASCII length' },
];

export type Content = 'n' | 'z' | 'text' | 'b';
export type FieldFmt =
  | { kind: 'n'; len: number }
  /** C (credit) or D (debit) followed by n digits. */
  | { kind: 'xn'; len: number }
  | { kind: 'text'; len: number }
  | { kind: 'b'; len: number }
  | { kind: 'var'; lenDigits: 2 | 3; max: number; content: Content };

export interface FieldDef { name: string; type: string; fmt: FieldFmt }

const n = (len: number) => ({ kind: 'n', len }) as const;
const xn = (len: number) => ({ kind: 'xn', len }) as const;
const t = (len: number) => ({ kind: 'text', len }) as const;
const b = (len: number) => ({ kind: 'b', len }) as const;
const ll = (max: number, content: Content) => ({ kind: 'var', lenDigits: 2, max, content }) as const;
const lll = (max: number, content: Content) => ({ kind: 'var', lenDigits: 3, max, content }) as const;

/** ISO 8583:1987 data elements 2–128 (names abridged). */
const TABLE_1987: Record<number, [string, string, FieldFmt]> = {
  2: ['Primary account number', 'n..19 LLVAR', ll(19, 'n')],
  3: ['Processing code', 'n6', n(6)],
  4: ['Amount, transaction', 'n12', n(12)],
  5: ['Amount, settlement', 'n12', n(12)],
  6: ['Amount, cardholder billing', 'n12', n(12)],
  7: ['Transmission date and time (MMDDhhmmss)', 'n10', n(10)],
  8: ['Amount, cardholder billing fee', 'n8', n(8)],
  9: ['Conversion rate, settlement', 'n8', n(8)],
  10: ['Conversion rate, cardholder billing', 'n8', n(8)],
  11: ['System trace audit number (STAN)', 'n6', n(6)],
  12: ['Local transaction time (hhmmss)', 'n6', n(6)],
  13: ['Local transaction date (MMDD)', 'n4', n(4)],
  14: ['Expiration date (YYMM)', 'n4', n(4)],
  15: ['Settlement date (MMDD)', 'n4', n(4)],
  16: ['Conversion date (MMDD)', 'n4', n(4)],
  17: ['Capture date (MMDD)', 'n4', n(4)],
  18: ['Merchant category code', 'n4', n(4)],
  19: ['Acquiring institution country code', 'n3', n(3)],
  20: ['PAN extended, country code', 'n3', n(3)],
  21: ['Forwarding institution country code', 'n3', n(3)],
  22: ['POS entry mode', 'n3', n(3)],
  23: ['Card sequence number', 'n3', n(3)],
  24: ['Network international identifier (NII)', 'n3', n(3)],
  25: ['POS condition code', 'n2', n(2)],
  26: ['POS PIN capture code', 'n2', n(2)],
  27: ['Authorisation ID response length', 'n1', n(1)],
  28: ['Amount, transaction fee', 'x+n8', xn(8)],
  29: ['Amount, settlement fee', 'x+n8', xn(8)],
  30: ['Amount, transaction processing fee', 'x+n8', xn(8)],
  31: ['Amount, settlement processing fee', 'x+n8', xn(8)],
  32: ['Acquiring institution ID', 'n..11 LLVAR', ll(11, 'n')],
  33: ['Forwarding institution ID', 'n..11 LLVAR', ll(11, 'n')],
  34: ['PAN, extended', 'ns..28 LLVAR', ll(28, 'text')],
  35: ['Track 2 data', 'z..37 LLVAR', ll(37, 'z')],
  36: ['Track 3 data', 'z..104 LLLVAR', lll(104, 'z')],
  37: ['Retrieval reference number', 'an12', t(12)],
  38: ['Authorisation ID response', 'an6', t(6)],
  39: ['Response code', 'an2', t(2)],
  40: ['Service restriction code', 'an3', t(3)],
  41: ['Card acceptor terminal ID', 'ans8', t(8)],
  42: ['Card acceptor ID (merchant)', 'ans15', t(15)],
  43: ['Card acceptor name / location', 'ans40', t(40)],
  44: ['Additional response data', 'an..25 LLVAR', ll(25, 'text')],
  45: ['Track 1 data', 'an..76 LLVAR', ll(76, 'text')],
  46: ['Additional data, ISO', 'an..999 LLLVAR', lll(999, 'text')],
  47: ['Additional data, national', 'an..999 LLLVAR', lll(999, 'text')],
  48: ['Additional data, private', 'an..999 LLLVAR', lll(999, 'text')],
  49: ['Currency code, transaction', 'n3', n(3)],
  50: ['Currency code, settlement', 'n3', n(3)],
  51: ['Currency code, cardholder billing', 'n3', n(3)],
  52: ['PIN data (encrypted PIN block)', 'b64', b(8)],
  53: ['Security related control information', 'n16', n(16)],
  54: ['Additional amounts', 'an..120 LLLVAR', lll(120, 'text')],
  55: ['ICC (chip) data, BER-TLV', 'b..255 LLLVAR', lll(255, 'b')],
  56: ['Reserved (ISO)', 'ans..999 LLLVAR', lll(999, 'text')],
  57: ['Reserved (national)', 'ans..999 LLLVAR', lll(999, 'text')],
  58: ['Reserved (national)', 'ans..999 LLLVAR', lll(999, 'text')],
  59: ['Reserved (national)', 'ans..999 LLLVAR', lll(999, 'text')],
  60: ['Reserved (national)', 'ans..999 LLLVAR', lll(999, 'text')],
  61: ['Reserved (private)', 'ans..999 LLLVAR', lll(999, 'text')],
  62: ['Reserved (private)', 'ans..999 LLLVAR', lll(999, 'text')],
  63: ['Reserved (private)', 'ans..999 LLLVAR', lll(999, 'text')],
  64: ['Message authentication code (MAC)', 'b64', b(8)],
  66: ['Settlement code', 'n1', n(1)],
  67: ['Extended payment code', 'n2', n(2)],
  68: ['Receiving institution country code', 'n3', n(3)],
  69: ['Settlement institution country code', 'n3', n(3)],
  70: ['Network management information code', 'n3', n(3)],
  71: ['Message number', 'n4', n(4)],
  72: ['Message number, last', 'n4', n(4)],
  73: ['Action date (YYMMDD)', 'n6', n(6)],
  74: ['Credits, number', 'n10', n(10)],
  75: ['Credits, reversal number', 'n10', n(10)],
  76: ['Debits, number', 'n10', n(10)],
  77: ['Debits, reversal number', 'n10', n(10)],
  78: ['Transfers, number', 'n10', n(10)],
  79: ['Transfers, reversal number', 'n10', n(10)],
  80: ['Inquiries, number', 'n10', n(10)],
  81: ['Authorisations, number', 'n10', n(10)],
  82: ['Credits, processing fee amount', 'n12', n(12)],
  83: ['Credits, transaction fee amount', 'n12', n(12)],
  84: ['Debits, processing fee amount', 'n12', n(12)],
  85: ['Debits, transaction fee amount', 'n12', n(12)],
  86: ['Credits, amount', 'n16', n(16)],
  87: ['Credits, reversal amount', 'n16', n(16)],
  88: ['Debits, amount', 'n16', n(16)],
  89: ['Debits, reversal amount', 'n16', n(16)],
  90: ['Original data elements', 'n42', n(42)],
  91: ['File update code', 'an1', t(1)],
  92: ['File security code', 'an2', t(2)],
  93: ['Response indicator', 'an5', t(5)],
  94: ['Service indicator', 'an7', t(7)],
  95: ['Replacement amounts', 'an42', t(42)],
  96: ['Message security code', 'b64', b(8)],
  97: ['Amount, net settlement', 'x+n16', xn(16)],
  98: ['Payee', 'ans25', t(25)],
  99: ['Settlement institution ID', 'n..11 LLVAR', ll(11, 'n')],
  100: ['Receiving institution ID', 'n..11 LLVAR', ll(11, 'n')],
  101: ['File name', 'ans..17 LLVAR', ll(17, 'text')],
  102: ['Account identification 1', 'ans..28 LLVAR', ll(28, 'text')],
  103: ['Account identification 2', 'ans..28 LLVAR', ll(28, 'text')],
  104: ['Transaction description', 'ans..100 LLLVAR', lll(100, 'text')],
  128: ['Message authentication code (MAC)', 'b64', b(8)],
};
for (let de = 105; de <= 127; de++) {
  const use = de <= 111 ? 'ISO' : de <= 119 ? 'national' : 'private';
  TABLE_1987[de] = [`Reserved (${use})`, 'ans..999 LLLVAR', lll(999, 'text')];
}


export const FIELD_DEFS: Record<number, FieldDef> = {};
for (const [k, [name, type, fmt]] of Object.entries(TABLE_1987)) FIELD_DEFS[Number(k)] = { name, type, fmt };

// ---------------------------------------------------------------- value notes

const MTI_CLASS: Record<string, string> = { '1': 'authorisation', '2': 'financial', '3': 'file action', '4': 'reversal / chargeback', '5': 'reconciliation', '6': 'administrative', '7': 'fee collection', '8': 'network management' };
const MTI_FUNCTION: Record<string, string> = { '0': 'request', '1': 'request response', '2': 'advice', '3': 'advice response', '4': 'notification', '5': 'notification acknowledgement', '6': 'instruction', '7': 'instruction acknowledgement' };
const MTI_ORIGIN: Record<string, string> = { '0': 'acquirer', '1': 'acquirer repeat', '2': 'issuer', '3': 'issuer repeat', '4': 'other', '5': 'other repeat' };
const MTI_VERSION: Record<string, string> = { '0': 'ISO 8583:1987', '1': 'ISO 8583:1993', '2': 'ISO 8583:2003', '8': 'national use', '9': 'private use' };

export function describeMti(mti: string): string {
  const [v, c, f, o] = mti.split('');
  const parts = [MTI_CLASS[c!] ?? `class ${c}`, MTI_FUNCTION[f!] ?? `function ${f}`, `from ${MTI_ORIGIN[o!] ?? `origin ${o}`}`];
  return `${parts.join(', ')} (${MTI_VERSION[v!] ?? `version ${v}`})`;
}

/** DE 22 positions 1–2: PAN entry mode (values common to Visa and Mastercard; networks add their own). */
const PAN_ENTRY: Record<string, string> = {
  '00': 'unknown / unspecified', '01': 'manual (key entry)', '02': 'magnetic stripe', '03': 'bar code', '04': 'OCR',
  '05': 'chip (contact ICC)', '07': 'contactless chip', '10': 'credential on file', '80': 'chip fallback to magnetic stripe',
  '90': 'magnetic stripe, full track read unaltered', '91': 'contactless magnetic stripe', '95': 'chip, card data may be unreliable',
};
/** DE 22 position 3: PIN entry capability. */
const PIN_CAP: Record<string, string> = { '0': 'unspecified', '1': 'terminal can accept PINs', '2': 'terminal cannot accept PINs', '8': 'PIN pad down' };
/** DE 25: POS condition code (ISO 8583:1987 / common network values). */
const POS_COND: Record<string, string> = {
  '00': 'normal presentment', '01': 'customer not present', '02': 'unattended terminal able to retain card', '03': 'merchant suspicious',
  '05': 'customer present, card not present', '06': 'pre-authorised request', '08': 'mail / telephone order', '59': 'e-commerce', '71': 'card present, magnetic stripe could not be read (key entered)',
};
/** DE 39: response codes (ISO 8583:1987; Y1/Z1/Y3/Z3 are the EMV terminal-generated codes of Book 4). */
const RESPONSE: Record<string, string> = {
  '00': 'approved', '01': 'refer to card issuer', '02': 'refer to card issuer, special condition', '03': 'invalid merchant', '04': 'pick up card',
  '05': 'do not honour', '06': 'error', '07': 'pick up card, special condition', '08': 'honour with identification', '10': 'approved for partial amount',
  '11': 'approved (VIP)', '12': 'invalid transaction', '13': 'invalid amount', '14': 'invalid card number', '15': 'no such issuer',
  '19': 're-enter transaction', '21': 'no action taken', '25': 'unable to locate record', '30': 'format error', '33': 'expired card, pick up',
  '41': 'lost card, pick up', '43': 'stolen card, pick up', '51': 'insufficient funds', '54': 'expired card', '55': 'incorrect PIN',
  '57': 'transaction not permitted to cardholder', '58': 'transaction not permitted to terminal', '59': 'suspected fraud', '61': 'exceeds withdrawal amount limit',
  '62': 'restricted card', '63': 'security violation', '65': 'exceeds withdrawal frequency limit', '68': 'response received too late', '75': 'PIN tries exceeded',
  '91': 'issuer or switch inoperative', '92': 'routing not possible', '94': 'duplicate transmission', '96': 'system malfunction',
  'Y1': 'offline approved (terminal, EMV)', 'Z1': 'offline declined (terminal, EMV)', 'Y3': 'unable to go online, approved offline (terminal, EMV)', 'Z3': 'unable to go online, declined offline (terminal, EMV)',
};
const ACCOUNT: Record<string, string> = { '00': 'default', '10': 'savings', '20': 'cheque / current', '30': 'credit' };

export function explainValue(de: number, v: string): string | undefined {
  if (de === 3 && v.length === 6) {
    const [ty, from, to] = [v.slice(0, 2), v.slice(2, 4), v.slice(4, 6)];
    return `type ${ty} ${transactionTypeName(ty) ?? '(not in this list)'}; from account ${from} ${ACCOUNT[from] ?? ''}; to account ${to} ${ACCOUNT[to] ?? ''}`.replace(/\s+;/g, ';').trim();
  }
  if (de === 22 && v.length === 3) {
    return `PAN entry ${v.slice(0, 2)}: ${PAN_ENTRY[v.slice(0, 2)] ?? 'not in this list (network-specific)'}; PIN entry ${v[2]}: ${PIN_CAP[v[2]!] ?? 'not in this list'}`;
  }
  if (de === 25) return POS_COND[v] ?? 'not in this list (network-specific)';
  if (de === 39) return RESPONSE[v] ?? 'not in this list (network-specific)';
  if ((de === 49 || de === 50 || de === 51) && currencyCode(v)) return currencyCode(v);
  return undefined;
}

