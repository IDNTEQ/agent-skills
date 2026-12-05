/**
 * Raw RSA (modular exponentiation). Ported from the idnteq.net emvtools
 * raw-RSA calculator (emvModPow). Client-side, BigInt-based. Certificate
 * recovery and verification are in certs.ts.
 */
import { hexToBigInt, bigIntToHex, modPow } from './hex';
import { EmvError } from './errors';

export interface RsaResult {
  result: string;
  bits: number;
}

/** Raw RSA: result = data^exp mod modulus. */
export function rsaModExp(dataHex: string, expHex: string, modulusHex: string): RsaResult {
  const data = hexToBigInt(dataHex);
  const exp = hexToBigInt(expHex);
  const mod = hexToBigInt(modulusHex);
  if (mod === 0n) throw new EmvError('rsa.modulusZero', 'Modulus is empty/zero.');
  if (data >= mod) throw new EmvError('rsa.dataTooLarge', 'Data must be smaller than the modulus.');
  const r = modPow(data, exp, mod);
  const modBytes = bigIntToHex(mod).length / 2;
  return { result: bigIntToHex(r, modBytes), bits: mod.toString(2).length };
}
