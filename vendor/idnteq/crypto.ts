/**
 * Block ciphers (DES / TDES / AES), modes, padding, MACs and KCV.
 *
 * From the idnteq.net EMV tools (ported from their earlier JavaScript version).
 * These implementations are cross-checked against NIST 3DES/AES vectors and
 * years of production EMV use. Do NOT rewrite the algorithm bodies — only the
 * type annotations were added.
 *
 * Everything runs client-side. No network calls, ever.
 */
import { EmvError } from './errors';

// ---------- DES ----------
const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
const P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const SBOX = [
  [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
  [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
  [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
  [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
  [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
  [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
  [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
  [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

type Byte = number;
type Bit = number;

function bytesToBits(bytes: ArrayLike<Byte>): Bit[] {
  const bits: Bit[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    for (let j = 7; j >= 0; j--) bits.push((b >> j) & 1);
  }
  return bits;
}
function bitsToBytes(bits: Bit[]): Byte[] {
  const out: Byte[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j]!;
    out.push(b);
  }
  return out;
}
function permute(bits: Bit[], table: number[]): Bit[] {
  return table.map((i) => bits[i - 1]!);
}

function desSubkeys(keyBytes: ArrayLike<Byte>): Bit[][] {
  const key = permute(bytesToBits(keyBytes), PC1);
  let C = key.slice(0, 28), D = key.slice(28);
  const subkeys: Bit[][] = [];
  for (const s of SHIFTS) {
    C = C.slice(s).concat(C.slice(0, s));
    D = D.slice(s).concat(D.slice(0, s));
    subkeys.push(permute(C.concat(D), PC2));
  }
  return subkeys;
}

function feistel(R: Bit[], K: Bit[]): Bit[] {
  const x = permute(R, E).map((b, i) => b ^ K[i]!);
  const out: Bit[] = [];
  for (let i = 0; i < 8; i++) {
    const c = x.slice(i * 6, i * 6 + 6);
    const row = (c[0]! << 1) | c[5]!;
    const col = (c[1]! << 3) | (c[2]! << 2) | (c[3]! << 1) | c[4]!;
    const val = SBOX[i]![row * 16 + col]!;
    for (let j = 3; j >= 0; j--) out.push((val >> j) & 1);
  }
  return permute(out, P);
}

function desBlock(keyBytes: ArrayLike<Byte>, block: ArrayLike<Byte>, decrypt: boolean): Byte[] {
  const keys = desSubkeys(keyBytes);
  if (decrypt) keys.reverse();
  const bits = permute(bytesToBits(block), IP);
  let L = bits.slice(0, 32), R = bits.slice(32);
  for (let i = 0; i < 16; i++) {
    const f = feistel(R, keys[i]!);
    const newR = L.map((b, j) => b ^ f[j]!);
    L = R;
    R = newR;
  }
  return bitsToBytes(permute(R.concat(L), FP));
}

function splitDesKey(keyBytes: ArrayLike<Byte>): [Byte[], Byte[], Byte[]] {
  const k = Array.from(keyBytes);
  if (k.length === 8) return [k, k, k];
  if (k.length === 16) return [k.slice(0, 8), k.slice(8, 16), k.slice(0, 8)];
  if (k.length === 24) return [k.slice(0, 8), k.slice(8, 16), k.slice(16, 24)];
  throw new EmvError('crypto.desKeyLength', 'DES key must be 8, 16 or 24 bytes');
}

export function tdesEncryptBlock(keyBytes: ArrayLike<Byte>, block: ArrayLike<Byte>): Byte[] {
  const k = splitDesKey(keyBytes);
  return desBlock(k[2], desBlock(k[1], desBlock(k[0], block, false), true), false);
}
export function tdesDecryptBlock(keyBytes: ArrayLike<Byte>, block: ArrayLike<Byte>): Byte[] {
  const k = splitDesKey(keyBytes);
  return desBlock(k[0], desBlock(k[1], desBlock(k[2], block, true), false), true);
}

// ---------- AES (encrypt + decrypt) ----------
const AES_SBOX = (() => {
  const sbox = new Uint8Array(256);
  const rotl8 = (x: number, n: number) => ((x << n) | (x >>> (8 - n))) & 0xff;
  let p = 1, q = 1;
  do {
    p = (p ^ (p << 1) ^ (p & 0x80 ? 0x11b : 0)) & 0xff;
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    sbox[p] = (q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63) & 0xff;
  } while (p !== 1);
  sbox[0] = 0x63;
  return sbox;
})();
const AES_INV_SBOX = (() => {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) inv[AES_SBOX[i]!] = i;
  return inv;
})();
const xtime = (b: number) => ((b << 1) ^ (b & 0x80 ? 0x1b : 0)) & 0xff;
function gmul(a: number, b: number): number {
  let p = 0;
  while (b) {
    if (b & 1) p ^= a;
    a = xtime(a);
    b >>= 1;
  }
  return p & 0xff;
}
function aesKeyExpansion(keyBytes: ArrayLike<Byte>) {
  const key = Array.from(keyBytes);
  const Nk = key.length / 4;
  const Nr = Nk + 6;
  const w: number[][] = [];
  for (let i = 0; i < Nk; i++) w.push(key.slice(4 * i, 4 * i + 4));
  let rcon = 1;
  for (let i = Nk; i < 4 * (Nr + 1); i++) {
    let temp = w[i - 1]!.slice();
    if (i % Nk === 0) {
      temp = [AES_SBOX[temp[1]!]! ^ rcon, AES_SBOX[temp[2]!]!, AES_SBOX[temp[3]!]!, AES_SBOX[temp[0]!]!];
      rcon = xtime(rcon);
    } else if (Nk > 6 && i % Nk === 4) {
      temp = temp.map((b) => AES_SBOX[b]!);
    }
    w.push(temp.map((b, j) => b ^ w[i - Nk]![j]!));
  }
  return { w, Nr };
}
export function aesEncryptBlock(keyBytes: ArrayLike<Byte>, block: ArrayLike<Byte>): Byte[] {
  if (![16, 24, 32].includes(keyBytes.length)) throw new EmvError('crypto.aesKeyLength', 'AES key must be 16, 24 or 32 bytes');
  const { w, Nr } = aesKeyExpansion(keyBytes);
  const s = Array.from(block);
  const addRoundKey = (round: number) => {
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) s[4 * c + r]! ^= w[4 * round + c]![r]!;
  };
  const subBytes = () => { for (let i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]!]!; };
  const shiftRows = () => {
    for (let r = 1; r < 4; r++) {
      const row = [s[r]!, s[r + 4]!, s[r + 8]!, s[r + 12]!];
      for (let c = 0; c < 4; c++) s[r + 4 * c] = row[(c + r) % 4]!;
    }
  };
  const mixColumns = () => {
    for (let c = 0; c < 4; c++) {
      const a = s.slice(4 * c, 4 * c + 4);
      s[4 * c] = xtime(a[0]!) ^ xtime(a[1]!) ^ a[1]! ^ a[2]! ^ a[3]!;
      s[4 * c + 1] = a[0]! ^ xtime(a[1]!) ^ xtime(a[2]!) ^ a[2]! ^ a[3]!;
      s[4 * c + 2] = a[0]! ^ a[1]! ^ xtime(a[2]!) ^ xtime(a[3]!) ^ a[3]!;
      s[4 * c + 3] = xtime(a[0]!) ^ a[0]! ^ a[1]! ^ a[2]! ^ xtime(a[3]!);
    }
  };
  addRoundKey(0);
  for (let round = 1; round < Nr; round++) { subBytes(); shiftRows(); mixColumns(); addRoundKey(round); }
  subBytes(); shiftRows(); addRoundKey(Nr);
  return s;
}
export function aesDecryptBlock(keyBytes: ArrayLike<Byte>, block: ArrayLike<Byte>): Byte[] {
  if (![16, 24, 32].includes(keyBytes.length)) throw new EmvError('crypto.aesKeyLength', 'AES key must be 16, 24 or 32 bytes');
  const { w, Nr } = aesKeyExpansion(keyBytes);
  const s = Array.from(block);
  const addRoundKey = (round: number) => {
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) s[4 * c + r]! ^= w[4 * round + c]![r]!;
  };
  const invSubBytes = () => { for (let i = 0; i < 16; i++) s[i] = AES_INV_SBOX[s[i]!]!; };
  const invShiftRows = () => {
    for (let r = 1; r < 4; r++) {
      const row = [s[r]!, s[r + 4]!, s[r + 8]!, s[r + 12]!];
      for (let c = 0; c < 4; c++) s[r + 4 * c] = row[(c - r + 4) % 4]!;
    }
  };
  const invMixColumns = () => {
    for (let c = 0; c < 4; c++) {
      const a = s.slice(4 * c, 4 * c + 4);
      s[4 * c] = gmul(a[0]!, 14) ^ gmul(a[1]!, 11) ^ gmul(a[2]!, 13) ^ gmul(a[3]!, 9);
      s[4 * c + 1] = gmul(a[0]!, 9) ^ gmul(a[1]!, 14) ^ gmul(a[2]!, 11) ^ gmul(a[3]!, 13);
      s[4 * c + 2] = gmul(a[0]!, 13) ^ gmul(a[1]!, 9) ^ gmul(a[2]!, 14) ^ gmul(a[3]!, 11);
      s[4 * c + 3] = gmul(a[0]!, 11) ^ gmul(a[1]!, 13) ^ gmul(a[2]!, 9) ^ gmul(a[3]!, 14);
    }
  };
  addRoundKey(Nr);
  for (let round = Nr - 1; round >= 1; round--) { invShiftRows(); invSubBytes(); addRoundKey(round); invMixColumns(); }
  invShiftRows(); invSubBytes(); addRoundKey(0);
  return s;
}

// ---------- Modes, padding, MACs ----------
export type Algo = 'des' | 'aes';
export type Mode = 'ecb' | 'cbc';
export type PadMethod = 'none' | 'pkcs7' | 'm1' | 'm2';

function blockCipher(algo: Algo, keyBytes: ArrayLike<Byte>) {
  if (algo === 'aes') {
    return { size: 16, enc: (b: ArrayLike<Byte>) => aesEncryptBlock(keyBytes, b), dec: (b: ArrayLike<Byte>) => aesDecryptBlock(keyBytes, b) };
  }
  return { size: 8, enc: (b: ArrayLike<Byte>) => tdesEncryptBlock(keyBytes, b), dec: (b: ArrayLike<Byte>) => tdesDecryptBlock(keyBytes, b) };
}

export function padData(data: number[], method: PadMethod, blockSize: number): number[] {
  const d = data.slice();
  if (method === 'none') {
    if (d.length === 0 || d.length % blockSize) throw new EmvError('crypto.dataMultipleOrPad', `Data must be a non-empty multiple of ${blockSize} bytes, or select a padding method`, { n: blockSize });
    return d;
  }
  if (method === 'pkcs7') {
    const n = blockSize - (d.length % blockSize);
    for (let i = 0; i < n; i++) d.push(n);
    return d;
  }
  if (method === 'm2') d.push(0x80);
  while (d.length % blockSize || d.length === 0) d.push(0);
  return d;
}

/**
 * Remove padding after decryption. Invalid padding is an error, never a
 * shortened plaintext: PKCS#7 requires all n padding bytes to equal n
 * (RFC 5652 §6.3) and both methods confine the padding to the final block.
 */
export function unpadData(data: number[], method: PadMethod, blockSize?: number): number[] {
  const d = data.slice();
  if (method === 'pkcs7') {
    const n = d[d.length - 1]!;
    if (!n || n > d.length || (blockSize !== undefined && n > blockSize)) throw new EmvError('crypto.pkcs7Invalid', 'Invalid PKCS#7 padding');
    for (let i = d.length - n; i < d.length; i++) {
      if (d[i] !== n) throw new EmvError('crypto.pkcs7Invalid', 'Invalid PKCS#7 padding');
    }
    return d.slice(0, d.length - n);
  }
  if (method === 'm2') {
    let i = d.length - 1;
    while (i >= 0 && d[i] === 0) i--;
    if (i < 0 || d[i] !== 0x80) throw new EmvError('crypto.m2Invalid', 'Invalid ISO 9797-1 Method 2 padding');
    if (blockSize !== undefined && d.length - i > blockSize) throw new EmvError('crypto.m2TooLong', 'Invalid ISO 9797-1 Method 2 padding (longer than one block)');
    return d.slice(0, i);
  }
  return d;
}

export function symCrypt(algo: Algo, mode: Mode, keyBytes: ArrayLike<Byte>, ivBytes: ArrayLike<Byte> | null, dataBytes: number[], decrypt: boolean): number[] {
  const c = blockCipher(algo, keyBytes);
  if (dataBytes.length === 0 || dataBytes.length % c.size) throw new EmvError('crypto.dataMultiple', `Data must be a non-empty multiple of ${c.size} bytes`, { n: c.size });
  let iv = ivBytes && ivBytes.length ? Array.from(ivBytes) : new Array(c.size).fill(0);
  if (iv.length !== c.size) throw new EmvError('crypto.ivLength', `IV must be ${c.size} bytes`, { n: c.size });
  const out: number[] = [];
  for (let i = 0; i < dataBytes.length; i += c.size) {
    const blk = dataBytes.slice(i, i + c.size);
    if (decrypt) {
      const p = c.dec(blk);
      for (let j = 0; j < c.size; j++) out.push(mode === 'cbc' ? p[j]! ^ iv[j]! : p[j]!);
      iv = blk;
    } else {
      const x = mode === 'cbc' ? blk.map((b, j) => b ^ iv[j]!) : blk;
      const e = c.enc(x);
      out.push(...e);
      iv = e;
    }
  }
  return out;
}

/** ISO 9797-1 MAC Algorithm 1: CBC-MAC over the (pre-padded) data, zero IV. */
export function cbcMac(algo: Algo, keyBytes: ArrayLike<Byte>, dataBytes: number[]): number[] {
  const c = blockCipher(algo, keyBytes);
  const enc = symCrypt(algo, 'cbc', keyBytes, null, dataBytes, false);
  return enc.slice(enc.length - c.size);
}

/** ISO 9797-1 MAC Algorithm 3 (ANSI X9.19 Retail MAC). Key = 16 bytes (K1||K2). */
export function retailMac(keyBytes: ArrayLike<Byte>, dataBytes: number[]): number[] {
  const k = Array.from(keyBytes);
  if (k.length !== 16) throw new EmvError('crypto.retailKeyLength', 'Retail MAC key must be 16 bytes (K1 || K2)');
  const k1 = k.slice(0, 8), k2 = k.slice(8, 16);
  const enc = symCrypt('des', 'cbc', k1, null, dataBytes, false);
  const last = enc.slice(enc.length - 8);
  return desBlock(k1, desBlock(k2, last, true), false);
}

/** AES-CMAC (NIST SP 800-38B / RFC 4493). Handles its own padding. */
export function aesCmac(keyBytes: ArrayLike<Byte>, dataBytes: number[]): number[] {
  const dbl = (b: number[]) => {
    const out = new Array(16).fill(0);
    let carry = 0;
    for (let i = 15; i >= 0; i--) { out[i] = ((b[i]! << 1) | carry) & 0xff; carry = (b[i]! >> 7) & 1; }
    if (carry) out[15] ^= 0x87;
    return out;
  };
  const L = aesEncryptBlock(keyBytes, new Array(16).fill(0));
  const K1 = dbl(L), K2 = dbl(K1);
  const complete = dataBytes.length > 0 && dataBytes.length % 16 === 0;
  const m = dataBytes.slice();
  if (!complete) { m.push(0x80); while (m.length % 16) m.push(0); }
  const sub = complete ? K1 : K2;
  for (let j = 0; j < 16; j++) m[m.length - 16 + j]! ^= sub[j]!;
  const enc = symCrypt('aes', 'cbc', keyBytes, null, m, false);
  return enc.slice(enc.length - 16);
}

// ---------- KCV ----------
import { hexToBytes, bytesToHex, normalizeHex } from './hex';

const DES_KEY_LENGTHS = [8, 16, 24];
const AES_KEY_LENGTHS = [16, 24, 32];

/**
 * Key Check Value for the stated algorithm. DES/TDES: encrypt 8 zero bytes,
 * take first 3 bytes. AES: encrypt 16 bytes of 0x01 (GlobalPlatform / SCP03
 * convention), first 3 bytes. A key whose length does not fit the stated
 * algorithm is an error; the algorithm is never switched silently.
 */
export function calcKcv(keyHex: string, type: Algo = 'des'): string {
  const key = Array.from(hexToBytes(keyHex));
  if (type === 'aes') {
    if (!AES_KEY_LENGTHS.includes(key.length)) throw new EmvError('crypto.aesKeyLength', `AES key must be 16, 24 or 32 bytes (got ${key.length}).`, { got: key.length });
    return bytesToHex(aesEncryptBlock(key, new Array(16).fill(0x01))).slice(0, 6);
  }
  if (!DES_KEY_LENGTHS.includes(key.length)) throw new EmvError('crypto.tdesKeyLength', `DES/TDES key must be 8, 16 or 24 bytes (got ${key.length}).`, { got: key.length });
  return bytesToHex(tdesEncryptBlock(key, new Array(8).fill(0))).slice(0, 6);
}

/**
 * Algorithm implied by a key length, when it is unambiguous: 8 bytes is DES,
 * 32 bytes is AES. 16 and 24 bytes fit both TDES and AES, so null is returned
 * and the caller must ask.
 */
export function algoForKeyLen(byteLen: number): Algo | null {
  if (byteLen === 8) return 'des';
  if (byteLen === 32) return 'aes';
  return null;
}

// ---------- Tool-level operations (shared by the widgets and the tests) ----------

/**
 * XOR key components. Every component must be valid hex and the same length as
 * the first; a bad component is an error rather than being skipped. Blank
 * entries (a component field not filled in yet) are ignored.
 */
export function combineKeyComponents(parts: string[]): string {
  const filled = parts.map((p, i) => ({ p, i })).filter((x) => normalizeHex(x.p).length > 0);
  if (!filled.length) throw new EmvError('crypto.enterKey', 'Enter a key.');
  let acc: number[] | null = null;
  for (const { p, i } of filled) {
    let bytes: number[];
    try { bytes = Array.from(hexToBytes(p)); } catch (e) { throw new EmvError('crypto.component', `Component ${i + 1}: ${(e as Error).message}`, { n: i + 1, inner: (e as Error).message }, e); }
    if (!acc) { acc = bytes; continue; }
    if (bytes.length !== acc.length) {
      throw new EmvError('crypto.componentLength', `Component ${i + 1} is ${bytes.length} bytes; the first component is ${acc.length} bytes. All components must have the same length.`, { n: i + 1, len: bytes.length, first: acc.length });
    }
    acc = acc.map((b, j) => b ^ bytes[j]!);
  }
  return bytesToHex(acc!);
}

export type MacType = 'iso9797-1-alg1' | 'retail' | 'aes-cmac';

/**
 * MAC calculator operation. `pad` applies to the DES MACs only (AES-CMAC pads
 * itself and accepts an empty message). With pad 'none' the message must
 * already be a non-empty multiple of 8 bytes; it is not padded for you.
 * ISO/IEC 9797-1 padding method 1 pads an empty message to one zero block
 * (§6.3.2: the padded data has at least one block), and method 2 to one block
 * 80 00 … 00, so an empty message is valid with either.
 */
export function computeMac(type: MacType, keyHex: string, dataHex: string, pad: 'none' | 'm1' | 'm2'): string {
  const key = Array.from(hexToBytes(keyHex));
  if (!key.length) throw new EmvError('crypto.enterKey', 'Enter a key.');
  const data = Array.from(hexToBytes(dataHex));
  if (type === 'aes-cmac') {
    if (!AES_KEY_LENGTHS.includes(key.length)) throw new EmvError('crypto.cmacKeyLength', `AES-CMAC key must be 16, 24 or 32 bytes (got ${key.length}).`, { got: key.length });
    return bytesToHex(aesCmac(key, data));
  }
  if (type === 'retail') {
    if (key.length !== 16) throw new EmvError('crypto.retailKeyLength', `Retail MAC key must be 16 bytes (K1 || K2); got ${key.length}.`, { got: key.length });
  } else if (!DES_KEY_LENGTHS.includes(key.length)) {
    throw new EmvError('crypto.tdesKeyLength', `DES/TDES key must be 8, 16 or 24 bytes (got ${key.length}).`, { got: key.length });
  }
  if (pad === 'none' && (data.length === 0 || data.length % 8)) {
    throw new EmvError('crypto.macNoPadding', `With padding "None" the message must be a non-empty multiple of 8 bytes (got ${data.length}). Select a padding method.`, { got: data.length });
  }
  const padded = padData(data, pad, 8);
  return bytesToHex(type === 'retail' ? retailMac(key, padded) : cbcMac('des', key, padded));
}

/**
 * Symmetric crypto tool operation: encrypt (pad first) or decrypt (unpad
 * after). The KCV is computed with the selected algorithm. An empty plaintext
 * is valid when a padding method is selected.
 */
export function runSymCrypt(opts: { algo: Algo; mode: Mode; pad: PadMethod; keyHex: string; ivHex: string; dataHex: string; decrypt: boolean }): { hex: string; kcv: string } {
  const key = Array.from(hexToBytes(opts.keyHex));
  if (!key.length) throw new EmvError('crypto.enterKey', 'Enter a key.');
  const lengths = opts.algo === 'aes' ? AES_KEY_LENGTHS : DES_KEY_LENGTHS;
  if (!lengths.includes(key.length)) {
    throw new EmvError(opts.algo === 'aes' ? 'crypto.aesKeyLength' : 'crypto.tdesKeyLength', `${opts.algo === 'aes' ? 'AES' : 'DES/TDES'} key must be ${lengths.join(', ').replace(/, (\d+)$/, ' or $1')} bytes (got ${key.length}).`, { got: key.length });
  }
  const blockSize = opts.algo === 'aes' ? 16 : 8;
  const iv = opts.mode === 'cbc' && normalizeHex(opts.ivHex) ? Array.from(hexToBytes(opts.ivHex)) : null;
  let data = Array.from(hexToBytes(opts.dataHex));
  if (!opts.decrypt) data = padData(data, opts.pad, blockSize);
  let res = symCrypt(opts.algo, opts.mode, key, iv, data, opts.decrypt);
  if (opts.decrypt && opts.pad !== 'none') res = unpadData(res, opts.pad, blockSize);
  return { hex: bytesToHex(res), kcv: calcKcv(opts.keyHex, opts.algo) };
}

// ---------- DES parity ----------
/** Set odd/even parity on the LSB of each byte. Ported from setParity. */
export function setByteParity(byte: number, parityType: 'odd' | 'even'): number {
  let bits = byte >> 1, ones = 0;
  for (let i = 0; i < 7; i++) if (bits & (1 << i)) ones++;
  const totalOnes = ones + (byte & 1);
  if (parityType === 'even') { if (totalOnes % 2 !== 0) byte ^= 1; }
  else { if (totalOnes % 2 === 0) byte ^= 1; }
  return byte;
}

export function fixParity(hex: string, parityType: 'odd' | 'even' = 'odd'): string {
  const bytes = Array.from(hexToBytes(hex));
  return bytesToHex(bytes.map((b) => setByteParity(b, parityType)));
}

/** Per-byte parity description: true = odd parity (DES convention). */
export function describeParity(hex: string): { byte: string; parity: 'odd' | 'even' }[] {
  const bytes = Array.from(hexToBytes(hex));
  return bytes.map((b) => {
    let ones = 0;
    for (let i = 0; i < 8; i++) if (b & (1 << i)) ones++;
    return { byte: b.toString(16).padStart(2, '0').toUpperCase(), parity: ones % 2 === 1 ? 'odd' : 'even' };
  });
}
