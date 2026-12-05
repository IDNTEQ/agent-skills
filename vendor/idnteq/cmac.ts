/**
 * CMAC (NIST SP 800-38B) over TDES (64-bit blocks, Rb = 0x1B) or AES (128-bit blocks, Rb = 0x87),
 * and the key check values that go with the key-block and DUKPT tools.
 *
 * TR-31 version B and D derive their key-block keys and compute their MACs with CMAC; X9.24-1:2017
 * Annex A gives the AES key check value as the CMAC of a zero block. Checked against node:crypto
 * (OpenSSL) and RFC 4493 in cmac.test.ts.
 */
import { tdesEncryptBlock, aesEncryptBlock } from './crypto';
import { bytesToHex } from './hex';

export type CmacAlgo = 'tdes' | 'aes';

function shiftLeft(b: number[], rb: number): number[] {
  const out = new Array(b.length).fill(0);
  let carry = 0;
  for (let i = b.length - 1; i >= 0; i--) { out[i] = ((b[i]! << 1) | carry) & 0xff; carry = (b[i]! >> 7) & 1; }
  if (carry) out[b.length - 1] ^= rb;
  return out;
}

/** CMAC of `data` (any length, including empty) under a TDES (8, 16 or 24 bytes) or AES key. */
export function cmac(algo: CmacAlgo, key: ArrayLike<number>, data: ArrayLike<number>): number[] {
  const n = algo === 'aes' ? 16 : 8;
  const enc = (b: number[]) => (algo === 'aes' ? aesEncryptBlock(key, b) : tdesEncryptBlock(key, b));
  const rb = algo === 'aes' ? 0x87 : 0x1b;
  const k1 = shiftLeft(enc(new Array(n).fill(0)), rb);
  const k2 = shiftLeft(k1, rb);
  const m = Array.from(data);
  const complete = m.length > 0 && m.length % n === 0;
  if (!complete) { m.push(0x80); while (m.length % n) m.push(0); }
  const sub = complete ? k1 : k2;
  for (let j = 0; j < n; j++) m[m.length - n + j]! ^= sub[j]!;
  let x = new Array(n).fill(0);
  for (let i = 0; i < m.length; i += n) x = enc(x.map((v, j) => v ^ m[i + j]!));
  return x;
}

/** AES key check value per ANSI X9.24-1:2017 Annex A: the leftmost bytes of CMAC(key, 16 zero bytes). */
export function aesCmacKcv(key: ArrayLike<number>, bytes = 3): string {
  return bytesToHex(cmac('aes', key, new Array(16).fill(0))).slice(0, bytes * 2);
}
