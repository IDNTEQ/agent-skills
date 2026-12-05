/**
 * EMV public-key certificates (EMV 4.4 Book 2 §5–6): RSA recovery with a CA
 * or issuer key, field extraction, public-key reconstruction and the SHA-1
 * hash check. Ported from the idnteq.net emvtools certificate tools (Parse
 * Issuer/ICC Certificate, Validate Certificate Chain, tryRecoverCert).
 *
 * Recovered certificate layout (Book 2 Tables 6 and 14):
 *   6A | format | issuer id (4) or PAN (10) | expiry MMYY (2) | serial (3) |
 *   hash algo (1) | pk algo (1) | pk length (1) | pk exponent length (1) |
 *   public key or leftmost digits (N - 36 issuer, N - 42 ICC) | hash (20) | BC
 *
 * Hash input (SHA-1): every recovered field from the format byte up to the
 * end of the "public key or leftmost digits" field (including BB padding),
 * then the remainder (tag 92 / 9F48), the exponent (9F32 / 9F47) and, for the
 * ICC certificate, the static data to be authenticated.
 *
 * The verdicts are kept apart. A matching hash shows the recovered bytes are
 * the ones the signer hashed; it does not make the certificate well formed.
 * A certificate is valid here only when its hash matches, its structure is
 * valid (header, trailer, format, BB padding, key and exponent lengths,
 * remainder, supported exponent) and its public key can be rebuilt. Trust
 * (the status of the CA key) and dates (expiry against a reference date) are
 * reported separately. PAN binding, revocation and scheme acceptance are not
 * checked.
 */
import { hexToBytes, bytesToHex, hexToBigInt, bigIntToHex, modPow, normalizeHex } from './hex';
import { sha1 } from './hash';

/** Lifecycle status of a CA key, from the sources listed with it. */
export type CaKeyStatus = 'production' | 'test' | 'unknown';
export interface CaKeySource {
  url: string;
  /** document or file name as published. */
  document: string;
  /** publication or revision date as stated by the source, if any. */
  date?: string;
}
export interface CaKey {
  network: string;
  rid: string;
  index: string;
  size: number;
  exponent: string;
  modulus: string;
  sha1: string;
  /** production / test / unknown; a key without a status (entered by hand, a test fixture) is unknown. */
  status?: CaKeyStatus;
  /** where the RID, index, modulus and checksum were compared. */
  sources?: CaKeySource[];
  /** expiry date (YYYY-MM-DD), only when a source that distributes keys to terminals states one. */
  expiry?: string;
  /** date the record was last compared with its sources (YYYY-MM-DD). */
  lastVerified?: string;
  /** why the record could not be verified; such a key is never used by auto-detection. */
  quarantine?: string;
}
export const caKeyStatus = (k: CaKey): CaKeyStatus => k.status ?? 'unknown';
const STATUS_WORD: Record<CaKeyStatus, string> = { production: 'production key', test: 'TEST key', unknown: 'status unknown' };
export const caKeyStatusWord = (k: CaKey) => (k.quarantine ? 'unverified, not used by auto-detect' : STATUS_WORD[caKeyStatus(k)]);
export const caKeyLabel = (k: CaKey) => `${k.network} index ${k.index} (${k.size}-bit, RID ${k.rid}, ${caKeyStatusWord(k)})`;

const h2 = (b: number) => b.toString(16).padStart(2, '0').toUpperCase();

/** Raw RSA public operation: cert^exp mod modulus, left-padded to the modulus length. */
export function rsaRecover(certHex: string, expHex: string, modHex: string): string {
  const mod = hexToBigInt(modHex);
  const exp = hexToBigInt(expHex);
  if (mod === 0n) throw new Error('The modulus is empty.');
  if (exp === 0n) throw new Error('The exponent is empty.');
  const c = hexToBigInt(certHex);
  if (c >= mod) throw new Error('The certificate value is not smaller than the modulus: wrong key, or the certificate is longer than the key.');
  return bigIntToHex(modPow(c, exp, mod), bigIntToHex(mod).length / 2);
}

export const hasSentinels = (hex: string) => /^6A/i.test(hex) && /BC$/i.test(hex);

/**
 * Find the CA key that recovers a certificate: keys whose modulus has the
 * certificate's length, in list order, optionally filtered; the first one
 * whose recovery starts with 6A and ends with BC is taken. Quarantined keys
 * (provenance not verified) are never tried here; they are returned in
 * `skipped` and can only be chosen explicitly.
 */
export function findCaKey(certHex: string, keys: CaKey[], filter?: (k: CaKey) => boolean): { key: CaKey | null; recoveredHex?: string; candidates: CaKey[]; skipped: CaKey[] } {
  const cert = normalizeHex(certHex).toUpperCase();
  const sized = keys.filter((k) => k.modulus.length === cert.length && (!filter || filter(k)));
  const candidates = sized.filter((k) => !k.quarantine);
  const skipped = sized.filter((k) => !!k.quarantine);
  for (const key of candidates) {
    try {
      const rec = rsaRecover(cert, key.exponent, key.modulus);
      if (hasSentinels(rec)) return { key, recoveredHex: rec, candidates, skipped };
    } catch { /* value >= modulus: not this key */ }
  }
  return { key: null, candidates, skipped };
}

export type CertKind = 'issuer' | 'icc';
export interface ParsedCert {
  kind: CertKind;
  recoveredHex: string;
  header: number;
  format: number;
  /** issuer identifier (4 bytes) or application PAN (10 bytes), hex. */
  idHex: string;
  /** expiry date as stored, MMYY. */
  expiry: string;
  serial: string;
  hashAlgo: number;
  pkAlgo: number;
  pkLen: number;
  pkExpLen: number;
  /** the whole "public key or leftmost digits" field, padding included. */
  leftmostHex: string;
  hashHex: string;
  trailer: number;
  /** structural problems visible in the recovered bytes alone. */
  problems: string[];
}

const ID_LEN: Record<CertKind, number> = { issuer: 4, icc: 10 };
const FORMAT: Record<CertKind, number> = { issuer: 0x02, icc: 0x04 };
const FORMAT_NAME: Record<number, string> = { 0x02: 'Issuer Public Key Certificate', 0x04: 'ICC Public Key Certificate' };
/** EMV Book 2 §6.1: N_IC ≤ N_I ≤ N_CA ≤ 248 bytes. */
export const MAX_KEY_BYTES = 248;
/** EMV Book 2 Annex B2.1: the public exponent is 3 or 2^16 + 1. */
export const SUPPORTED_EXPONENTS = ['03', '010001'];

/** Minimum recovered length: 6A + fixed fields + hash + BC (36 issuer, 42 ICC). */
export const minCertBytes = (kind: CertKind) => 1 + 1 + ID_LEN[kind] + 2 + 3 + 4 + 20 + 1;

/** MMYY in BCD with a month 01–12. */
const validMmyy = (mmyy: string) => /^(0[1-9]|1[0-2])\d\d$/.test(mmyy);
/** EMV two-digit years: 00–49 are 2000–2049, 50–99 are 1950–1999 (EMV Book 4 §6.7.3). */
export const expiryYear = (mmyy: string) => { const yy = Number(mmyy.slice(2, 4)); return (yy < 50 ? 2000 : 1900) + yy; };

export function parseRecoveredCert(recoveredHex: string, kind: CertKind): ParsedCert {
  const b = hexToBytes(recoveredHex);
  const min = minCertBytes(kind);
  if (b.length < min) throw new Error(`The recovered ${kind === 'issuer' ? 'issuer' : 'ICC'} certificate is ${b.length} bytes; it needs at least ${min}.`);
  const idEnd = 2 + ID_LEN[kind];
  const c: ParsedCert = {
    kind,
    recoveredHex: bytesToHex(b),
    header: b[0]!,
    format: b[1]!,
    idHex: bytesToHex(b.slice(2, idEnd)),
    expiry: bytesToHex(b.slice(idEnd, idEnd + 2)),
    serial: bytesToHex(b.slice(idEnd + 2, idEnd + 5)),
    hashAlgo: b[idEnd + 5]!,
    pkAlgo: b[idEnd + 6]!,
    pkLen: b[idEnd + 7]!,
    pkExpLen: b[idEnd + 8]!,
    leftmostHex: bytesToHex(b.slice(idEnd + 9, b.length - 21)),
    hashHex: bytesToHex(b.slice(b.length - 21, b.length - 1)),
    trailer: b[b.length - 1]!,
    problems: [],
  };
  if (c.header !== 0x6a) c.problems.push(`Header is ${h2(c.header)}; expected 6A.`);
  if (c.trailer !== 0xbc) c.problems.push(`Trailer is ${h2(c.trailer)}; expected BC.`);
  if (c.format !== FORMAT[kind]) c.problems.push(`Certificate format is ${h2(c.format)}${FORMAT_NAME[c.format] ? ` (${FORMAT_NAME[c.format]})` : ''}; expected ${h2(FORMAT[kind])} (${FORMAT_NAME[FORMAT[kind]]}).`);
  if (!validMmyy(c.expiry)) c.problems.push(`Expiry date ${c.expiry} is not a valid MMYY date.`);
  if (c.hashAlgo !== 0x01) c.problems.push(`Hash algorithm indicator is ${h2(c.hashAlgo)}; only 01 (SHA-1) is defined.`);
  if (c.pkAlgo !== 0x01) c.problems.push(`Public key algorithm indicator is ${h2(c.pkAlgo)}; expected 01 (RSA).`);
  if (c.pkLen === 0) c.problems.push('Public key length is 0: the certificate holds no key.');
  else if (c.pkLen > MAX_KEY_BYTES) c.problems.push(`Public key length is ${c.pkLen} bytes; EMV keys are at most ${MAX_KEY_BYTES} bytes.`);
  if (c.pkExpLen !== 1 && c.pkExpLen !== 3) c.problems.push(`Public key exponent length is ${c.pkExpLen} byte(s); EMV exponents are 1 byte (03) or 3 bytes (010001).`);
  const left = hexToBytes(c.leftmostHex);
  if (c.pkLen > 0 && c.pkLen <= left.length && left.slice(c.pkLen).some((x) => x !== 0xbb)) {
    c.problems.push('The bytes after the key in the certificate are not all BB padding.');
  }
  return c;
}

/** Plain-language field list for display. */
export function certFields(c: ParsedCert): { label: string; value: string }[] {
  const pan = c.idHex.replace(/F+$/i, '');
  return [
    { label: 'Header', value: `${h2(c.header)}${c.header === 0x6a ? '' : ' (expected 6A)'}` },
    { label: 'Certificate format', value: `${h2(c.format)}${FORMAT_NAME[c.format] ? ` (${FORMAT_NAME[c.format]})` : ''}` },
    c.kind === 'issuer'
      ? { label: 'Issuer identifier', value: `${c.idHex} (BIN ${c.idHex.replace(/F+$/i, '') || '-'})` }
      : { label: 'Application PAN', value: `${c.idHex} (PAN ${pan || '-'})` },
    { label: 'Expiry (MMYY)', value: validMmyy(c.expiry) ? `${c.expiry} (${c.expiry.slice(0, 2)}/${expiryYear(c.expiry)})` : `${c.expiry} (not a valid date)` },
    { label: 'Serial number', value: c.serial },
    { label: 'Hash algorithm', value: `${h2(c.hashAlgo)}${c.hashAlgo === 1 ? ' (SHA-1)' : ''}` },
    { label: 'Public key algorithm', value: `${h2(c.pkAlgo)}${c.pkAlgo === 1 ? ' (RSA)' : ''}` },
    { label: 'Public key length', value: `${c.pkLen} bytes (${c.pkLen * 8} bits)` },
    { label: 'Public key exponent length', value: `${c.pkExpLen} byte${c.pkExpLen === 1 ? '' : 's'}` },
    { label: 'Hash in certificate', value: c.hashHex },
    { label: 'Trailer', value: `${h2(c.trailer)}${c.trailer === 0xbc ? '' : ' (expected BC)'}` },
  ];
}

export interface RebuiltKey {
  /** the public key modulus, when it could be rebuilt. */
  modulusHex?: string;
  /** padding after the key inside the certificate (should be all BB; parseRecoveredCert checks it). */
  paddingHex: string;
  /** a remainder is needed because the key is longer than the certificate field. */
  needsRemainder: boolean;
  /** remainder problems: missing, wrong length, or given when the key needs none. */
  problems: string[];
}

/** Rebuild the certified public key from the leftmost-digits field and the remainder. */
export function rebuildPublicKey(c: ParsedCert, remainderHex = ''): RebuiltKey {
  const left = hexToBytes(c.leftmostHex);
  const rem = hexToBytes(remainderHex);
  const problems: string[] = [];
  const tagRem = c.kind === 'issuer' ? 'tag 92' : 'tag 9F48';
  if (c.pkLen === 0) {
    // No key to rebuild; parseRecoveredCert reports the zero length.
    if (rem.length) problems.push(`A remainder (${tagRem}) was given, but the certificate holds no key.`);
    return { paddingHex: bytesToHex(left), needsRemainder: false, problems };
  }
  if (c.pkLen <= left.length) {
    if (rem.length) problems.push(`A remainder (${tagRem}) was given, but the ${c.pkLen}-byte key fits in the certificate, so there is no remainder.`);
    return { modulusHex: bytesToHex(left.slice(0, c.pkLen)), paddingHex: bytesToHex(left.slice(c.pkLen)), needsRemainder: false, problems };
  }
  const need = c.pkLen - left.length;
  if (rem.length !== need) {
    problems.push(rem.length
      ? `The remainder (${tagRem}) is ${rem.length} bytes; this ${c.pkLen}-byte key needs ${need}.`
      : `The ${c.pkLen}-byte key does not fit in the certificate: enter the ${need}-byte remainder (${tagRem}).`);
    return { paddingHex: '', needsRemainder: true, problems };
  }
  return { modulusHex: bytesToHex(left) + bytesToHex(rem), paddingHex: '', needsRemainder: true, problems };
}

/**
 * Problems with the exponent supplied for the certified key (tag 9F32 for the
 * issuer key, 9F47 for the ICC key): it must be 03 or 010001 and have the
 * length the certificate declares.
 */
export function exponentProblems(c: ParsedCert, exponentHex: string): string[] {
  const tag = c.kind === 'issuer' ? 'tag 9F32' : 'tag 9F47';
  const exp = normalizeHex(exponentHex).toUpperCase();
  if (!exp) return [`No exponent given (${tag}): the key cannot be used without it, and the hash covers it.`];
  let len: number;
  try { len = hexToBytes(exp).length; } catch (e) { return [`The exponent (${tag}): ${(e as Error).message}`]; }
  const out: string[] = [];
  if (!SUPPORTED_EXPONENTS.includes(exp)) out.push(`The exponent (${tag}) is ${exp}; EMV allows 03 or 010001.`);
  if (len !== c.pkExpLen) out.push(`The exponent (${tag}) is ${len} byte${len === 1 ? '' : 's'}; the certificate declares ${c.pkExpLen}.`);
  return out;
}

export interface HashCheck {
  supported: boolean;
  inputHex: string;
  calculated: string;
  inCert: string;
  match: boolean;
  notes: string[];
}

/** The SHA-1 input of Book 2 Table 6 / Table 14. */
export function certHashInput(c: ParsedCert, remainderHex = '', exponentHex = '', staticDataHex = ''): Uint8Array {
  const rec = hexToBytes(c.recoveredHex);
  return new Uint8Array([...rec.slice(1, rec.length - 21), ...hexToBytes(remainderHex), ...hexToBytes(exponentHex), ...hexToBytes(staticDataHex)]);
}

export async function checkCertHash(c: ParsedCert, remainderHex = '', exponentHex = '', staticDataHex = ''): Promise<HashCheck> {
  const input = certHashInput(c, remainderHex, exponentHex, staticDataHex);
  const notes: string[] = [];
  if (c.hashAlgo !== 0x01) {
    return { supported: false, inputHex: bytesToHex(input), calculated: '', inCert: c.hashHex, match: false, notes: [`Hash algorithm ${h2(c.hashAlgo)} is not SHA-1; the hash is not checked.`] };
  }
  const calculated = bytesToHex(await sha1(input));
  const match = calculated === c.hashHex;
  const expLen = hexToBytes(exponentHex).length;
  if (!match) {
    if (!expLen) notes.push(`No exponent given (${c.kind === 'issuer' ? 'tag 9F32' : 'tag 9F47'}); the hash includes it.`);
    else if (expLen !== c.pkExpLen) notes.push(`The exponent is ${expLen} byte(s); the certificate says ${c.pkExpLen}.`);
    if (c.pkLen > hexToBytes(c.leftmostHex).length && !hexToBytes(remainderHex).length) notes.push(`No remainder given (${c.kind === 'issuer' ? 'tag 92' : 'tag 9F48'}); this key needs one and the hash includes it.`);
    if (c.kind === 'icc' && !normalizeHex(staticDataHex)) notes.push('No static data to be authenticated given; the ICC certificate hash includes it.');
  }
  return { supported: true, inputHex: bytesToHex(input), calculated, inCert: c.hashHex, match, notes };
}

// ---------- Structure verdict and dates ----------

export interface StructureCheck {
  valid: boolean;
  /** every structural problem: recovered fields, padding, key length, remainder, exponent, chain key lengths. */
  problems: string[];
}

/**
 * Structural verdict for one certificate, separate from the hash: the fields
 * of the recovered certificate, the rebuilt key (remainder rules) and the
 * supplied exponent. `maxKeyBytes` is the length of the key that recovered
 * the certificate (Book 2 §6.1: N_IC ≤ N_I ≤ N_CA), when known.
 */
export function checkCertStructure(c: ParsedCert, key: RebuiltKey, exponentHex: string, maxKeyBytes?: number): StructureCheck {
  const problems = [...c.problems, ...key.problems, ...exponentProblems(c, exponentHex)];
  if (maxKeyBytes !== undefined && c.pkLen > maxKeyBytes) {
    problems.push(`The certified key is ${c.pkLen} bytes, longer than the ${maxKeyBytes}-byte key that recovered the certificate (EMV requires N_IC ≤ N_I ≤ N_CA).`);
  }
  return { valid: problems.length === 0, problems };
}

/**
 * One-call verdict for an issuer or ICC certificate recovered elsewhere:
 * hash, structure, and both together.
 */
export function assessCertificate(c: ParsedCert, key: RebuiltKey, hash: HashCheck, exponentHex: string, maxKeyBytes?: number): { structure: StructureCheck; valid: boolean } {
  const structure = checkCertStructure(c, key, exponentHex, maxKeyBytes);
  return { structure, valid: hash.supported && hash.match && structure.valid && !!key.modulusHex };
}

export interface CertDates {
  /** MMYY as stored. */
  expiry: string;
  /** false when the stored value is not a valid MMYY date. */
  readable: boolean;
  /** last day the certificate is valid (YYYY-MM-DD): the end of the expiry month. */
  validThrough?: string;
  referenceDate: string;
  expired?: boolean;
  text: string;
}

const pad2 = (n: number) => String(n).padStart(2, '0');
/** A date in the local time zone as YYYY-MM-DD (today by default). */
export const todayIso = (d = new Date()) => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;

/** Expiry of a certificate against a reference date: information, not part of the chain verdict. */
export function certDates(expiryMmyy: string, referenceDate: string): CertDates {
  if (!validMmyy(expiryMmyy)) return { expiry: expiryMmyy, readable: false, referenceDate, text: `Expiry ${expiryMmyy} is not a valid MMYY date.` };
  const year = expiryYear(expiryMmyy), month = Number(expiryMmyy.slice(0, 2));
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const validThrough = `${year}-${pad2(month)}-${pad2(lastDay)}`;
  const expired = referenceDate > validThrough;
  return {
    expiry: expiryMmyy, readable: true, validThrough, referenceDate, expired,
    text: expired
      ? `Expired: valid through ${validThrough}, before the reference date ${referenceDate}.`
      : `Not expired: valid through ${validThrough} (reference date ${referenceDate}).`,
  };
}

/**
 * The line shown in red under the dates of an expired certificate. A terminal
 * checks the expiry during offline data authentication (EMV 4.4 Book 2 §5.3
 * and §6.4), so an expired certificate fails it; the chain's cryptographic
 * verdict is not changed.
 */
export function expiryConsequence(d: CertDates): string | undefined {
  return d.readable && d.expired ? `Expired on ${d.validThrough}: a terminal would fail offline data authentication.` : undefined;
}

// ---------- Certificate chain ----------

export type CaChoice = { mode: 'auto' } | { mode: 'key'; key: CaKey } | { mode: 'manual'; modulusHex: string; exponentHex: string };
export interface CertInput {
  /** 'signed' = as stored on the card (tag 90 / 9F46); 'recovered' = already opened (6A … BC). */
  mode: 'signed' | 'recovered';
  certHex: string;
  remainderHex: string;
  exponentHex: string;
}
export interface ChainInput {
  issuer?: CertInput & { ca: CaChoice };
  icc?: CertInput & { staticDataHex: string };
  /** date the expiry dates are compared with (YYYY-MM-DD); today when omitted. */
  referenceDate?: string;
}
export interface CertSide {
  cert: ParsedCert;
  key: RebuiltKey;
  hash: HashCheck;
  /** structural verdict (fields, padding, key length, remainder, exponent). */
  structure: StructureCheck;
  /** hash matches, structure valid and the public key rebuilt. */
  valid: boolean;
  /** expiry against the reference date: information only. */
  dates: CertDates;
  /** CA key that recovered the issuer certificate (database or auto-detect). */
  caKey?: CaKey;
  /** how the certificate was recovered, in words. */
  recoveredWith?: string;
}
export type TrustLevel = 'production' | 'test' | 'unknown' | 'unverified' | 'entered' | 'none';
export interface ChainTrust {
  /** true only for a valid chain recovered with a production CA key from the database. */
  trusted: boolean;
  level: TrustLevel;
  text: string;
}
export interface ChainResult {
  issuer?: CertSide;
  issuerError?: string;
  icc?: CertSide;
  iccError?: string;
  /**
   * Both certificates given as signed data and recovered (issuer with a CA
   * key, ICC with the rebuilt issuer key), both hashes matching, both
   * structures valid and both public keys rebuilt. Says nothing about the CA
   * key's status: see `trust`.
   */
  chainValid: boolean;
  trust: ChainTrust;
  referenceDate: string;
}

function chainTrust(out: ChainResult, input: ChainInput): ChainTrust {
  if (!out.chainValid) {
    const why = input.issuer?.mode === 'recovered' || input.icc?.mode === 'recovered'
      ? 'a certificate was pasted already recovered, so its signature was not checked'
      : 'the chain is not valid';
    return { trusted: false, level: 'none', text: `Not established: ${why}.` };
  }
  const k = out.issuer!.caKey;
  if (!k) return { trusted: false, level: 'entered', text: 'Not established: the CA key was entered by hand, so whether it is a production or a test key is not known.' };
  if (k.quarantine) return { trusted: false, level: 'unverified', text: `Not established: the CA key (${k.network} index ${k.index}) could not be verified against a published source. ${k.quarantine}` };
  const st = caKeyStatus(k);
  if (st === 'test') return { trusted: false, level: 'test', text: `Recovered with a TEST CA key (${k.network} index ${k.index}): this is test data, not a production card.` };
  if (st === 'unknown') return { trusted: false, level: 'unknown', text: `The CA key (${k.network} index ${k.index}) is in public lists, but no source checked states whether it is a production or a test key.` };
  return { trusted: true, level: 'production', text: `Rooted in a production CA key (${k.network} index ${k.index}${k.expiry ? `, CA key expiry ${k.expiry}` : ''}).` };
}

function sideOf(cert: ParsedCert, key: RebuiltKey, hash: HashCheck, exponentHex: string, referenceDate: string, maxKeyBytes?: number) {
  return { cert, key, hash, ...assessCertificate(cert, key, hash, exponentHex, maxKeyBytes), dates: certDates(cert.expiry, referenceDate) };
}

export async function validateChain(input: ChainInput, keys: CaKey[]): Promise<ChainResult> {
  const referenceDate = input.referenceDate || todayIso();
  const out: ChainResult = { chainValid: false, trust: { trusted: false, level: 'none', text: '' }, referenceDate };
  const iss = input.issuer && normalizeHex(input.issuer.certHex) ? input.issuer : undefined;
  if (iss) {
    try {
      let recovered: string;
      let caKey: CaKey | undefined;
      let recoveredWith: string;
      const cert = normalizeHex(iss.certHex).toUpperCase();
      hexToBytes(cert);
      if (iss.mode === 'recovered') {
        recovered = cert;
        recoveredWith = 'already recovered (no RSA step)';
      } else if (iss.ca.mode === 'auto') {
        const f = findCaKey(cert, keys);
        if (!f.key) {
          const sizes = [...new Set(keys.map((k) => k.size))].sort((a, b) => a - b).join(', ');
          const skipped = f.skipped.length
            ? ` ${f.skipped.length} unverified key(s) of this length were not tried (${f.skipped.map((k) => `${k.network} index ${k.index}`).join(', ')}); choose one from the list to try it.`
            : '';
          throw new Error((f.candidates.length
            ? `None of the ${f.candidates.length} CA key(s) of ${cert.length * 4} bits in the database recovers this certificate (no 6A … BC). It may be signed by a CA key that is not in the database: pick or paste the CA key.`
            : `No CA key in the database has the certificate's length (${cert.length / 2} bytes, ${cert.length * 4} bits). Database key sizes: ${sizes} bits.`) + skipped);
        }
        recovered = f.recoveredHex!;
        caKey = f.key;
        recoveredWith = `auto-detected: ${caKeyLabel(f.key)}`;
      } else {
        const mod = iss.ca.mode === 'key' ? iss.ca.key.modulus : normalizeHex(iss.ca.modulusHex).toUpperCase();
        const exp = iss.ca.mode === 'key' ? iss.ca.key.exponent : iss.ca.exponentHex;
        if (!mod) throw new Error('Enter the CA modulus.');
        if (mod.length !== cert.length) throw new Error(`The CA modulus is ${mod.length / 2} bytes and the certificate ${cert.length / 2}; an issuer certificate has the length of the CA modulus.`);
        recovered = rsaRecover(cert, exp, mod);
        if (!hasSentinels(recovered)) throw new Error(`Recovery with this CA key does not give 6A … BC (got ${recovered.slice(0, 2)} … ${recovered.slice(-2)}): wrong CA key or exponent.`);
        caKey = iss.ca.mode === 'key' ? iss.ca.key : undefined;
        recoveredWith = caKey ? caKeyLabel(caKey) : 'the CA key entered (status not known)';
      }
      const parsed = parseRecoveredCert(recovered, 'issuer');
      const key = rebuildPublicKey(parsed, iss.remainderHex);
      const hash = await checkCertHash(parsed, iss.remainderHex, iss.exponentHex);
      out.issuer = { ...sideOf(parsed, key, hash, iss.exponentHex, referenceDate, iss.mode === 'signed' ? cert.length / 2 : undefined), caKey, recoveredWith };
    } catch (e) { out.issuerError = (e as Error).message; }
  }

  const icc = input.icc && normalizeHex(input.icc.certHex) ? input.icc : undefined;
  if (icc) {
    try {
      const cert = normalizeHex(icc.certHex).toUpperCase();
      hexToBytes(cert);
      let recovered: string;
      let recoveredWith: string;
      let maxKeyBytes: number | undefined;
      if (icc.mode === 'recovered') {
        recovered = cert;
        recoveredWith = 'already recovered (no RSA step)';
      } else {
        if (!out.issuer) throw new Error(out.issuerError ? 'The issuer certificate could not be read, so there is no issuer public key to recover the ICC certificate with.' : 'Enter the issuer certificate: its public key recovers the ICC certificate.');
        const mod = out.issuer.key.modulusHex;
        if (!mod) throw new Error('The issuer public key could not be rebuilt (see the issuer certificate), so the ICC certificate cannot be recovered.');
        const exp = input.issuer!.exponentHex;
        if (!normalizeHex(exp)) throw new Error('Enter the issuer public key exponent (tag 9F32): it is needed to recover the ICC certificate.');
        // An issuer key with a structural problem is not used for the next step.
        const unusable = [...out.issuer.cert.problems, ...out.issuer.key.problems, ...exponentProblems(out.issuer.cert, exp)];
        if (unusable.length) throw new Error(`The issuer public key is not usable, so the ICC certificate is not recovered: ${unusable.join(' ')}`);
        if (mod.length !== cert.length) throw new Error(`The ICC certificate is ${cert.length / 2} bytes and the issuer public key ${mod.length / 2}; an ICC certificate has the length of the issuer modulus.`);
        recovered = rsaRecover(cert, exp, mod);
        if (!hasSentinels(recovered)) throw new Error(`Recovery with the issuer public key does not give 6A … BC (got ${recovered.slice(0, 2)} … ${recovered.slice(-2)}). Check the issuer exponent and remainder, and that this ICC certificate belongs to this issuer key.`);
        recoveredWith = 'the issuer public key recovered above';
        maxKeyBytes = mod.length / 2;
      }
      const parsed = parseRecoveredCert(recovered, 'icc');
      const key = rebuildPublicKey(parsed, icc.remainderHex);
      const hash = await checkCertHash(parsed, icc.remainderHex, icc.exponentHex, icc.staticDataHex);
      out.icc = { ...sideOf(parsed, key, hash, icc.exponentHex, referenceDate, maxKeyBytes), recoveredWith };
    } catch (e) { out.iccError = (e as Error).message; }
  }
  out.chainValid = !!(out.issuer?.valid && out.icc?.valid && input.issuer?.mode === 'signed' && input.icc?.mode === 'signed');
  out.trust = chainTrust(out, input);
  return out;
}
