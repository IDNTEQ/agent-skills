/**
 * DUKPT (Derived Unique Key Per Transaction), host side: from the base derivation key (BDK) and
 * the key serial number (KSN) to the device's initial key and the keys of one transaction.
 *
 * TDES DUKPT (ANSI X9.24-1:2009, Annex A): KSN of 10 bytes, the last 21 bits the transaction
 * counter. Initial key (IPEK) = TDES(BDK, KSN₈ with the counter cleared) ‖ TDES(BDK ⊕ C0C0C0C0
 * 00000000 C0C0C0C0 00000000, same). For each counter bit set, most significant first, the bit is
 * set in the KSN register and the key goes through the non-reversible key generation process. The
 * transaction key is then XORed with a variant per use (PIN, MAC request and response, data
 * request and response); the data keys are the variant encrypted with itself (TDES ECB, each half).
 *
 * AES DUKPT (ANSI X9.24-3:2017): KSN of 12 bytes = initial key ID (BDK ID 4 bytes ‖ derivation ID
 * 4 bytes) ‖ 32-bit counter. Each key is AES-ECB(derivation key, derivation data) block by block,
 * the derivation data naming the key usage, the key type and length, and the KSN data.
 *
 * Checked against the published X9.24-1:2009 Annex A.4 and X9.24-3:2017 supplement test vectors and
 * node:crypto in dukpt.test.ts. Test keys only.
 */
import { EmvError } from './errors';
import { bytesToHex, hexToBytes } from './hex';
import { tdesEncryptBlock, aesEncryptBlock, calcKcv } from './crypto';
import { aesCmacKcv } from './cmac';

const err = (code: string, message: string, params: Record<string, string | number> = {}) => new EmvError(code, message, params);
const xor = (a: number[], b: number[]) => a.map((v, i) => v ^ b[i]!);
const bitsSet = (n: number) => { let c = 0; for (let x = n >>> 0; x; x >>>= 1) c += x & 1; return c; };

/** The counter bits that are set, most significant first, as values (0x10, 0x01, …). */
export function counterBits(counter: number, width: number): number[] {
  const out: number[] = [];
  for (let b = width - 1; b >= 0; b--) if ((counter >>> b) & 1) out.push(2 ** b);
  return out;
}

// ---------------------------------------------------------------- TDES DUKPT

export const TDES_VARIANTS = {
  pin: '00000000000000FF00000000000000FF',
  macRequest: '000000000000FF00000000000000FF00',
  macResponse: '00000000FF00000000000000FF000000',
  dataRequest: '0000000000FF00000000000000FF0000',
  dataResponse: '000000FF00000000000000FF00000000',
} as const;
export type TdesVariant = keyof typeof TDES_VARIANTS;

export interface DukptKey { key: string; kcv: string }

export interface TdesDukptResult {
  ksn: string;
  /** the leftmost 59 bits (key set ID and device ID) with the counter bits cleared. */
  initialKsn: string;
  keySetId: string;
  deviceId: string;
  counter: number;
  setBits: number[];
  /** X9.24-1 devices skip counters with more than 10 bits set. */
  tooManyBits: boolean;
  bdkKcv: string;
  ipek: DukptKey;
  /** one step per counter bit: the KSN register after setting the bit, and the key it gives. */
  steps: { bit: number; ksnRegister: string; key: string }[];
  transactionKey: DukptKey;
  variants: Record<TdesVariant, DukptKey>;
  dataRequestKey: DukptKey;
  dataResponseKey: DukptKey;
}

const C0 = [0xc0, 0xc0, 0xc0, 0xc0, 0, 0, 0, 0, 0xc0, 0xc0, 0xc0, 0xc0, 0, 0, 0, 0];

/** The non-reversible key generation process (X9.24-1:2009 A.2) for a 16-byte key and the rightmost 8 KSN register bytes. */
function nrkgp(key: number[], ksnReg8: number[]): number[] {
  const half = (k: number[]) => {
    const kl = k.slice(0, 8), kr = k.slice(8, 16);
    return xor(tdesEncryptBlock(kl, xor(ksnReg8, kr)), kr);
  };
  const right = half(key);
  const left = half(xor(key, C0));
  return [...left, ...right];
}

const kcvT = (k: number[]) => calcKcv(bytesToHex(k), 'des');
const tkey = (k: number[]): DukptKey => ({ key: bytesToHex(k), kcv: kcvT(k) });

export function tdesDukpt(bdkHex: string, ksnHex: string): TdesDukptResult {
  const bdk = Array.from(hexToBytes(bdkHex));
  if (bdk.length !== 16) throw err('dukpt.tdesBdk', `A TDES DUKPT BDK is a double-length key of 16 bytes; got ${bdk.length}.`, { got: bdk.length });
  const ksn = Array.from(hexToBytes(ksnHex));
  if (ksn.length !== 10) throw err('dukpt.tdesKsn', `A TDES DUKPT KSN is 10 bytes (20 hex digits); got ${ksn.length}.`, { got: ksn.length });
  const counter = ((ksn[7]! & 0x1f) << 16) | (ksn[8]! << 8) | ksn[9]!;
  const init = ksn.slice();
  init[7]! &= 0xe0; init[8] = 0; init[9] = 0;
  const ipek = [...tdesEncryptBlock(bdk, init.slice(0, 8)), ...tdesEncryptBlock(xor(bdk, C0), init.slice(0, 8))];
  const reg = init.slice(2);
  let key = ipek;
  const steps: TdesDukptResult['steps'] = [];
  for (const bit of counterBits(counter, 21)) {
    reg[5]! |= (bit >>> 16) & 0xff; reg[6]! |= (bit >>> 8) & 0xff; reg[7]! |= bit & 0xff;
    key = nrkgp(key, reg);
    steps.push({ bit, ksnRegister: bytesToHex(reg), key: bytesToHex(key) });
  }
  const variants = Object.fromEntries((Object.keys(TDES_VARIANTS) as TdesVariant[]).map((v) => [v, tkey(xor(key, Array.from(hexToBytes(TDES_VARIANTS[v]))))])) as Record<TdesVariant, DukptKey>;
  const owf = (v: DukptKey) => {
    const k = Array.from(hexToBytes(v.key));
    return tkey([...tdesEncryptBlock(k, k.slice(0, 8)), ...tdesEncryptBlock(k, k.slice(8))]);
  };
  const device = (((ksn[5]! << 16) | (ksn[6]! << 8) | ksn[7]!) >>> 5);
  return {
    ksn: bytesToHex(ksn),
    initialKsn: bytesToHex(init),
    keySetId: bytesToHex(ksn.slice(0, 5)),
    deviceId: device.toString(16).toUpperCase().padStart(5, '0'),
    counter,
    setBits: counterBits(counter, 21),
    tooManyBits: bitsSet(counter) > 10,
    bdkKcv: kcvT(bdk),
    ipek: tkey(ipek),
    steps,
    transactionKey: tkey(key),
    variants,
    dataRequestKey: owf(variants.dataRequest),
    dataResponseKey: owf(variants.dataResponse),
  };
}

// ---------------------------------------------------------------- AES DUKPT

export type AesDukptKeyType = '2TDEA' | '3TDEA' | 'AES128' | 'AES192' | 'AES256';
/** algorithm indicator and length in bits (X9.24-3:2017 Table 2). */
export const AES_DUKPT_KEY_TYPES: Record<AesDukptKeyType, { alg: number; bits: number }> = {
  '2TDEA': { alg: 0, bits: 128 },
  '3TDEA': { alg: 1, bits: 192 },
  AES128: { alg: 2, bits: 128 },
  AES192: { alg: 3, bits: 192 },
  AES256: { alg: 4, bits: 256 },
};

/** Key usage indicators (X9.24-3:2017 Table 3), working keys only. */
export const AES_DUKPT_USAGES = {
  kek: 0x0002,
  pin: 0x1000,
  macGenerate: 0x2000,
  macVerify: 0x2001,
  macBoth: 0x2002,
  dataEncrypt: 0x3000,
  dataDecrypt: 0x3001,
  dataBoth: 0x3002,
} as const;
export type AesDukptUsage = keyof typeof AES_DUKPT_USAGES;
const KEY_DERIVATION = 0x8000;
const KEY_DERIVATION_INITIAL = 0x8001;

const bdkType = (n: number): AesDukptKeyType => (n === 16 ? 'AES128' : n === 24 ? 'AES192' : 'AES256');

function derivationData(usage: number, type: AesDukptKeyType, ksnData: number[]): number[] {
  const t = AES_DUKPT_KEY_TYPES[type];
  return [0x01, 0x01, usage >> 8, usage & 0xff, t.alg >> 8, t.alg & 0xff, t.bits >> 8, t.bits & 0xff, ...ksnData];
}

function deriveAes(key: number[], data: number[]): number[] {
  const bits = (data[6]! << 8) | data[7]!;
  const out: number[] = [];
  for (let i = 1; out.length * 8 < bits; i++) {
    const d = data.slice();
    d[1] = i;
    out.push(...aesEncryptBlock(key, d));
  }
  return out.slice(0, bits / 8);
}

/** KCV of a derived key: TDES encrypt-zeros for TDES keys; AES CMAC of a zero block (X9.24-1:2017 Annex A) for AES keys. */
export function dukptKcv(key: number[], type: AesDukptKeyType): string {
  return type === '2TDEA' || type === '3TDEA' ? kcvT(key) : aesCmacKcv(key);
}

/** Working key types the tool derives from a BDK: AES keys no longer than the BDK (X9.24-3:2017 §6.1.3), and both TDES types. */
export function aesWorkingTypes(bdkLen: number): AesDukptKeyType[] {
  return (Object.keys(AES_DUKPT_KEY_TYPES) as AesDukptKeyType[]).filter((t) => t.endsWith('TDEA') || AES_DUKPT_KEY_TYPES[t].bits / 8 <= bdkLen);
}

export interface AesDukptResult {
  ksn: string;
  initialKeyId: string;
  bdkId: string;
  derivationId: string;
  counter: number;
  setBits: number[];
  /** X9.24-3 counters have at most 16 bits set. */
  tooManyBits: boolean;
  bdkType: AesDukptKeyType;
  bdkKcv: string;
  initialKey: DukptKey;
  steps: { bit: number; counter: string; key: string }[];
  /** the intermediate derivation key for this counter (the key the working keys are derived from). */
  derivationKey: DukptKey;
  workingType: AesDukptKeyType;
  working: Record<AesDukptUsage, DukptKey & { data: string }>;
}

export function aesDukpt(bdkHex: string, ksnHex: string, workingType: AesDukptKeyType): AesDukptResult {
  const bdk = Array.from(hexToBytes(bdkHex));
  if (![16, 24, 32].includes(bdk.length)) throw err('dukpt.aesBdk', `An AES DUKPT BDK is an AES key of 16, 24 or 32 bytes; got ${bdk.length}.`, { got: bdk.length });
  const ksn = Array.from(hexToBytes(ksnHex));
  if (ksn.length !== 12) throw err('dukpt.aesKsn', `An AES DUKPT KSN is 12 bytes (24 hex digits): the 8-byte initial key ID and a 4-byte counter; got ${ksn.length}.`, { got: ksn.length });
  const type = bdkType(bdk.length);
  if (!aesWorkingTypes(bdk.length).includes(workingType)) {
    throw err('dukpt.workingType', `An ${workingType} working key is longer than the ${type} BDK it would come from; X9.24-3 does not allow that.`, { w: workingType, b: type });
  }
  const ikid = ksn.slice(0, 8);
  const counter = ((ksn[8]! << 24) | (ksn[9]! << 16) | (ksn[10]! << 8) | ksn[11]!) >>> 0;
  const initialKey = deriveAes(bdk, derivationData(KEY_DERIVATION_INITIAL, type, ikid));
  let key = initialKey;
  let working = 0;
  const steps: AesDukptResult['steps'] = [];
  const be32 = (n: number) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  for (const bit of counterBits(counter, 32)) {
    working = (working | bit) >>> 0;
    key = deriveAes(key, derivationData(KEY_DERIVATION, type, [...ikid.slice(4), ...be32(working)]));
    steps.push({ bit, counter: bytesToHex(be32(working)), key: bytesToHex(key) });
  }
  const workingKeys = Object.fromEntries((Object.keys(AES_DUKPT_USAGES) as AesDukptUsage[]).map((u) => {
    const data = derivationData(AES_DUKPT_USAGES[u], workingType, [...ikid.slice(4), ...be32(counter)]);
    const k = deriveAes(key, data);
    return [u, { key: bytesToHex(k), kcv: dukptKcv(k, workingType), data: bytesToHex(data) }];
  })) as AesDukptResult['working'];
  return {
    ksn: bytesToHex(ksn),
    initialKeyId: bytesToHex(ikid),
    bdkId: bytesToHex(ikid.slice(0, 4)),
    derivationId: bytesToHex(ikid.slice(4)),
    counter,
    setBits: counterBits(counter, 32),
    tooManyBits: bitsSet(counter) > 16,
    bdkType: type,
    bdkKcv: aesCmacKcv(bdk),
    initialKey: { key: bytesToHex(initialKey), kcv: aesCmacKcv(initialKey) },
    steps,
    derivationKey: { key: bytesToHex(key), kcv: aesCmacKcv(key) },
    workingType,
    working: workingKeys,
  };
}
