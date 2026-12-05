/**
 * CVV / CVC calculator (Visa CVV / Mastercard CVC family). The magstripe card
 * verification value: PAN || expiry || service-code, padded to 16 digits, run
 * through the standard DES/TDES "encrypt-XOR-encrypt" process and decimalised.
 *
 * Reuses the crypto core. All client-side.
 */
import { hexToBytes, bytesToHex } from './hex';
import { tdesEncryptBlock, tdesDecryptBlock, calcKcv } from './crypto';
import { EmvError } from './errors';

export interface CvvStep {
  label: string;
  value: string;
}
export interface CvvResult {
  cvv: string;
  steps: CvvStep[];
  kcvA: string;
  kcvB: string;
}

/**
 * Standard CVV/CVC generation (Visa method).
 * @param cvkHex  CVK pair: 16 bytes (CVKA || CVKB) or 8 bytes (single, doubled).
 * @param pan     Primary account number: 8–19 digits (spaces/dashes allowed).
 * @param expiry  Exactly 4 digits, in the order the scheme specifies (YYMM is common).
 * @param service Exactly 3 digits. By convention 000 is used for CVV2 and 999
 *                for iCVV; the track's own service code (e.g. 201) for CVV1.
 *
 * Missing, over-long or non-numeric fields are rejected; nothing is padded or
 * truncated to fit.
 */
export function calcCvv(cvkHex: string, pan: string, expiry: string, service: string): CvvResult {
  const key = Array.from(hexToBytes(cvkHex));
  if (key.length !== 8 && key.length !== 16) throw new EmvError('cvv.cvkLength', 'CVK must be 8 or 16 bytes (CVKA || CVKB).');
  const cvkA = key.slice(0, 8);
  const cvkB = key.length === 16 ? key.slice(8, 16) : key.slice(0, 8);

  const panD = pan.replace(/[\s-]/g, '');
  if (!/^\d{8,19}$/.test(panD)) throw new EmvError('pan.digits8to19', 'PAN must be 8 to 19 decimal digits.');
  const expD = expiry.trim();
  if (!/^\d{4}$/.test(expD)) throw new EmvError('cvv.expiry', 'Expiry must be exactly 4 decimal digits.');
  const svcD = service.trim();
  if (!/^\d{3}$/.test(svcD)) throw new EmvError('cvv.serviceCode', 'Service code must be exactly 3 decimal digits.');

  // Build the data field: PAN || expiry || service code, then pad with zeros to 32 hex nibbles.
  const field = (panD + expD + svcD).padEnd(32, '0');

  const block1Hex = field.slice(0, 16);
  const block2Hex = field.slice(16, 32);
  const b1 = Array.from(hexToBytes(block1Hex));
  const b2 = Array.from(hexToBytes(block2Hex));

  const steps: CvvStep[] = [];
  steps.push({ label: 'Data field (PAN|expiry|service, zero-padded)', value: field });

  // Step 1: DES-encrypt block 1 with CVKA.
  const e1 = desEcb(cvkA, b1);
  steps.push({ label: 'DES(CVKA, block1)', value: bytesToHex(e1) });

  // Step 2: XOR with block 2.
  const x = e1.map((v, i) => v ^ b2[i]!);
  steps.push({ label: 'XOR block2', value: bytesToHex(x) });

  // Step 3: TDES: DES-encrypt with CVKA, decrypt CVKB, encrypt CVKA.
  const out = desEcb(cvkA, desEcbDecrypt(cvkB, desEcb(cvkA, x)));
  steps.push({ label: 'TDES(CVKA,CVKB,CVKA, result)', value: bytesToHex(out) });

  // Step 4: decimalise — scan the hex; take digits 0-9 first, then map A-F to 0-5.
  const hex = bytesToHex(out);
  const digits: string[] = [];
  for (const ch of hex) if (/[0-9]/.test(ch)) digits.push(ch);
  for (const ch of hex) if (/[A-F]/.test(ch)) digits.push(String(parseInt(ch, 16) - 10));
  const cvv = digits.slice(0, 3).join('');
  steps.push({ label: 'Decimalised (digits then A-F→0-5)', value: hex + ' → ' + cvv });

  return {
    cvv,
    steps,
    kcvA: calcKcv(bytesToHex(cvkA), 'des'),
    kcvB: calcKcv(bytesToHex(cvkB), 'des'),
  };
}

function desEcb(key: number[], block: number[]): number[] {
  // single DES via TDES with a doubled key acts as DES; use the 8-byte path.
  return tdesEncryptBlock(key, block);
}
function desEcbDecrypt(key: number[], block: number[]): number[] {
  // For an 8-byte key, tdesDecrypt == single DES decrypt.
  return tdesDecryptBlock(key, block);
}
