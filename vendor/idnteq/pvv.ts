/**
 * Visa PIN Verification Value (PVV): how an issuer checks a PIN without storing it.
 *
 * TSP (transformed security parameter), 16 digits = the 11 rightmost PAN digits
 * excluding the check digit ‖ the PVK index (1 digit) ‖ the 4 leftmost PIN digits.
 * Encrypt the TSP under the PVK pair (TDES, PVKA ‖ PVKB), then decimalise: take the
 * decimal digits of the result left to right; if fewer than 4, continue with the hex
 * digits A–F minus 10. The first 4 digits are the PVV.
 *
 * Checked against the psec generate_visa_pvv examples and node:crypto in pvv.test.ts
 * and journey.test.ts. Test keys only.
 */
import { hexToBytes, bytesToHex } from './hex';
import { tdesEncryptBlock } from './crypto';
import { EmvError } from './errors';

export interface PvvResult {
  /** the 11 PAN digits used: the rightmost 11 before the check digit. */
  panDigits: string;
  tsp: string;
  encrypted: string;
  /** decimal digits of the encrypted TSP, left to right. */
  decimals: string;
  /** A–F digits mapped to 0–5, used only when there are fewer than 4 decimal digits. */
  fromLetters: string;
  pvv: string;
}

export function calcPvv(pvkHex: string, pan: string, pvki: string, pin: string): PvvResult {
  const key = Array.from(hexToBytes(pvkHex));
  if (key.length !== 16 && key.length !== 24) throw new EmvError('pvv.pvkLength', `The PVK is a key pair (PVKA ‖ PVKB) of 16 bytes, or a 24-byte TDES key; got ${key.length} bytes.`, { got: key.length });
  const panD = pan.replace(/[\s-]/g, '');
  if (!/^\d{12,19}$/.test(panD)) throw new EmvError('pvv.pan', 'The PAN is 12 to 19 digits.');
  if (!/^\d$/.test(pvki)) throw new EmvError('pvv.pvki', 'The PVK index (PVKI) is one digit, 0 to 9.');
  if (!/^\d{4,12}$/.test(pin)) throw new EmvError('pvv.pin', 'The PIN is 4 to 12 digits.');
  const panDigits = panD.slice(0, -1).slice(-11);
  const tsp = panDigits + pvki + pin.slice(0, 4);
  const encrypted = bytesToHex(tdesEncryptBlock(key, hexToBytes(tsp)));
  const decimals = [...encrypted].filter((c) => c >= '0' && c <= '9').join('');
  const fromLetters = decimals.length < 4
    ? [...encrypted].filter((c) => c >= 'A').map((c) => String(parseInt(c, 16) - 10)).join('').slice(0, 4 - decimals.length)
    : '';
  return { panDigits, tsp, encrypted, decimals, fromLetters, pvv: (decimals + fromLetters).slice(0, 4) };
}

/** Verify a PVV from the card or the issuer's database against a PIN: the PIN is right when the computed PVV equals it. */
export function verifyPvv(pvkHex: string, pan: string, pvki: string, pin: string, pvv: string): PvvResult & { match: boolean } {
  if (!/^\d{4}$/.test(pvv)) throw new EmvError('pvv.pvv', 'The PVV to verify is 4 digits.');
  const r = calcPvv(pvkHex, pan, pvki, pin);
  return { ...r, match: r.pvv === pvv };
}
