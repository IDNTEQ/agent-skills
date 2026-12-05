/**
 * SHA-1 / SHA-256 through the Web Crypto API (crypto.subtle), as the
 * idnteq.net emvtools Hash tab did. Runs in the browser and in Node 20+.
 */
import { hexToBytes, bytesToHex } from './hex';
import { EmvError } from './errors';

export type HashAlg = 'SHA-1' | 'SHA-256';

export async function digest(alg: HashAlg, data: Uint8Array | number[]): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new EmvError('hash.noWebCrypto', 'Web Crypto (crypto.subtle) is not available in this browser.');
  return new Uint8Array(await subtle.digest(alg, new Uint8Array(data)));
}

/** Hash of hex input (separators allowed; empty input is the hash of no bytes). */
export async function hashHex(alg: HashAlg, hex: string): Promise<string> {
  return bytesToHex(await digest(alg, hexToBytes(hex)));
}

export const sha1 = (data: Uint8Array | number[]) => digest('SHA-1', data);
