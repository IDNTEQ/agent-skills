/**
 * ARQC / Application Cryptogram engine — the flagship tool.
 *
 * What is implemented, and what each part was checked against:
 *  - Card key (UDK, the ICC master key) derivation from the IMK, EMV Book 2 A1.4:
 *    Option A (rightmost 16 digits of PAN ‖ PSN) and Option B (SHA-1 of
 *    PAN ‖ PSN, decimalised; only differs from Option A for PANs longer than
 *    16 digits). Option B is checked against the pyemv kd.py examples.
 *  - Session key: either the EMV Common Session Key (CSK, EMV Book 2 A1.3.1,
 *    diversified by the ATC) or none (SK = UDK, the card key is used directly).
 *  - Cryptogram: Retail MAC (ISO 9797-1 Algorithm 3) over the transaction data,
 *    padded with ISO 9797-1 Method 1 (zeros) or Method 2 (80 then zeros), or
 *    supplied already padded.
 *  - ARPC (EMV Book 2 §8.2), computed over the ARQC as received:
 *      method 1: ARPC = TDES(SK, ARQC ⊕ (ARC ‖ 00×6)), 8 bytes; tag 91 = ARPC ‖ ARC;
 *      method 2: ARPC = leftmost 4 bytes of Retail-MAC(SK, ARQC ‖ CSU ‖ PAD),
 *                Method 2 padding; tag 91 = ARPC ‖ CSU ‖ PAD.
 *    Method 2 is checked against the pyemv VisaCVN18 example (ARPC 76503F48).
 *
 * Profiles (the ICC master key option, session key, padding and ARPC method of
 * a cryptogram version):
 *  - Visa CVN 10: Option A, SK = UDK, Method 1 padding, ARPC method 1 (AWS vector).
 *  - Visa CVN 18 / 22: Option B, EMV CSK, Method 2 padding, ARPC method 2
 *    (AWS vector for the ARQC; pyemv VisaCVN18 for Option B and the ARPC).
 *  - EMV CSK: Option A, EMV CSK, Method 2 padding. AWS documents Mastercard
 *    CVN 14/15 as EMV CSK, so they can be computed with this option when the
 *    user supplies their transaction data; there is no Mastercard preset and no
 *    Mastercard example has been checked. Mastercard CVN 12/13 (a proprietary
 *    session key that includes the unpredictable number) is not supported.
 *
 * The value of the tool is the *trace*: every intermediate value (UDK, KCVs,
 * session key, padded data block) is returned, plus auto-diagnosis that retries
 * common mistakes on a mismatch.
 *
 * All client-side. Test keys only.
 */
import { hexToBytes, bytesToHex, normalizeHex } from './hex';
import { tdesEncryptBlock, retailMac, calcKcv } from './crypto';
import { sha1Sync } from './sha1';

/** 'emv-csk' = EMV Common Session Key; 'udk' = no session key (SK = UDK). */
export type SessionKeyMethod = 'emv-csk' | 'udk';
/** ISO 9797-1 padding method for the cryptogram data: 1 = zeros, 2 = 80 then zeros. */
export type ArqcPadding = 'm1' | 'm2';
/** EMV Book 2 A1.4 ICC master key (UDK) derivation option. */
export type UdkOption = 'A' | 'B';
/** EMV Book 2 §8.2 ARPC method. */
export type ArpcMethod = 'm1' | 'm2';

export interface ArqcProfile {
  id: string;
  label: string;
  /** extra context shown under the profile selector. */
  note: string;
  derivation: UdkOption;
  sessionMethod: SessionKeyMethod;
  padding: ArqcPadding;
  arpc: ArpcMethod;
}

/** Presets; each Visa combination is confirmed by a published example. */
export const ARQC_PROFILES: ArqcProfile[] = [
  {
    id: 'visa-cvn18', label: 'Visa CVN 18 / 22',
    note: 'Option B card key, EMV common session key, Method 2 padding, ARPC method 2. Option B only differs from Option A for PANs longer than 16 digits.',
    derivation: 'B', sessionMethod: 'emv-csk', padding: 'm2', arpc: 'm2',
  },
  {
    id: 'visa-cvn10', label: 'Visa CVN 10',
    note: 'Option A card key used directly (SK = UDK, no session key), Method 1 (zero) padding, ARPC method 1.',
    derivation: 'A', sessionMethod: 'udk', padding: 'm1', arpc: 'm1',
  },
  {
    id: 'emv-csk', label: 'EMV common session key (Option A)',
    note: 'Option A card key, EMV common session key, Method 2 padding, ARPC method 1. AWS Payment Cryptography documents Mastercard CVN 14 and 15 as EMV CSK: enter their transaction data in the order the version defines. There is no Mastercard preset and no Mastercard example has been checked. Mastercard CVN 12 and 13 use a Mastercard-specific session key that includes the unpredictable number; it is not supported.',
    derivation: 'A', sessionMethod: 'emv-csk', padding: 'm2', arpc: 'm1',
  },
];

export interface ArqcInput {
  /** Either IMK (derive UDK) or a pre-derived UDK. 16 bytes. */
  keyHex: string;
  keyIsUdk: boolean;
  /** PAN digits (8–19). Used only when deriving the UDK from an IMK. */
  pan: string;
  /** PAN sequence number, exactly 2 decimal digits. Used only with an IMK. */
  psn: string;
  /** UDK derivation option (default A). Used only with an IMK. */
  derivation?: UdkOption;
  /** ATC, exactly 2 bytes hex. Used only by the EMV CSK method. */
  atc: string;
  /** Transaction data already concatenated in the order the CVN requires. */
  dataHex: string;
  /** The data already carries its padding: use it as is (it must be a multiple of 8 bytes). */
  dataIsPadded?: boolean;
  sessionMethod: SessionKeyMethod;
  padding: ArqcPadding;
  /** ARQC to verify (8 bytes); if empty, generate only. */
  expectedArqc?: string;
  /**
   * Authorisation Response Code for an ARPC method 1: 2 bytes hex (e.g. 3030 = ASCII "00").
   * Optional. The ARPC is computed over the ARQC to verify when one is given (the ARQC
   * the issuer received), otherwise over the computed ARQC.
   */
  arc?: string;
}

export interface TraceStep { label: string; value: string; note?: string }
export interface ArqcResult {
  udk: string;
  udkKcv: string;
  sessionKey: string;
  sessionKeyKcv: string;
  paddedData: string;
  arqc: string;
  verdict?: 'match' | 'mismatch' | 'generated';
  arpc?: string;
  trace: TraceStep[];
  diagnosis?: string[];
}

function exactHex(value: string, bytes: number, name: string): number[] {
  let b: number[];
  try { b = Array.from(hexToBytes(value)); } catch (e) { throw new Error(`${name}: ${(e as Error).message}`); }
  if (b.length !== bytes) throw new Error(`${name} must be exactly ${bytes} byte${bytes === 1 ? '' : 's'} (${bytes * 2} hex digits); got ${normalizeHex(value).length} digits.`);
  return b;
}

function checkPanPsn(pan: string, psn: string): { panD: string; psnD: string } {
  const panD = pan.replace(/[\s-]/g, '');
  if (!/^\d{8,19}$/.test(panD)) throw new Error('PAN must be 8 to 19 decimal digits.');
  const psnD = psn.trim();
  if (!/^\d{2}$/.test(psnD)) throw new Error('PSN must be exactly 2 decimal digits (use 00 if the card has no PAN sequence number).');
  return { panD, psnD };
}

export interface UdkDerivationInput {
  /** the 16 digits that are encrypted. */
  y: string;
  /** how Y was formed, for the trace. */
  how: string;
  /** Option B only: SHA-1 of PAN ‖ PSN. */
  sha1?: string;
}

/**
 * The 16-digit value Y that the IMK encrypts (EMV Book 2 A1.4).
 * Option A: rightmost 16 digits of PAN ‖ PSN, left-padded with zeros.
 * Option B (PANs longer than 16 digits; otherwise identical to Option A):
 * SHA-1 of PAN ‖ PSN (left-padded with one 0 to an even number of digits),
 * then the decimal digits of the hash left to right, then its letters A–F as
 * 0–5, first 16 digits.
 */
export function udkInputY(pan: string, psn: string, option: UdkOption = 'A'): UdkDerivationInput {
  const { panD, psnD } = checkPanPsn(pan, psn);
  if (option === 'A' || panD.length <= 16) {
    return { y: (panD + psnD).slice(-16).padStart(16, '0'), how: option === 'B' ? 'Option B with a PAN of 16 digits or fewer = Option A: rightmost 16 digits of PAN ‖ PSN' : 'rightmost 16 digits of PAN ‖ PSN' };
  }
  const x = (panD + psnD).length % 2 ? '0' + panD + psnD : panD + psnD;
  const digest = bytesToHex(sha1Sync(hexToBytes(x)));
  let y = [...digest].filter((c) => c >= '0' && c <= '9').join('');
  if (y.length < 16) y += [...digest].filter((c) => c >= 'A').map((c) => String(parseInt(c, 16) - 10)).join('');
  return { y: y.slice(0, 16), sha1: digest, how: `SHA-1(${x}), decimal digits first, then A–F as 0–5; first 16 digits` };
}

function oddParity(key: number[]): number[] {
  return key.map((b) => {
    let ones = 0;
    for (let i = 1; i < 8; i++) if (b & (1 << i)) ones++;
    return (ones % 2 === 0) ? (b | 1) : (b & 0xfe);
  });
}

/** EMV UDK (ICC master key) derivation from the IMK. PAN: 8–19 digits. PSN: 2 digits. */
export function deriveUdk(imkHex: string, pan: string, psn: string, option: UdkOption = 'A'): number[] {
  const imk = exactHex(imkHex, 16, 'IMK');
  const yBytes = Array.from(hexToBytes(udkInputY(pan, psn, option).y));
  const left = tdesEncryptBlock(imk, yBytes);
  const right = tdesEncryptBlock(imk, yBytes.map((b) => b ^ 0xff));
  return oddParity(left.concat(right));
}

/** EMV Common Session Key derivation (Book 2 A1.3.1): diversify UDK by the 2-byte ATC. */
export function deriveCsk(udk: number[], atcHex: string): number[] {
  if (udk.length !== 16) throw new Error('UDK must be 16 bytes.');
  const atc = exactHex(atcHex, 2, 'ATC');
  // SK_A = TDES(UDK)[ATC || F0 || 00*5] ; SK_B = TDES(UDK)[ATC || 0F || 00*5]
  const skA = tdesEncryptBlock(udk, [atc[0]!, atc[1]!, 0xf0, 0, 0, 0, 0, 0]);
  const skB = tdesEncryptBlock(udk, [atc[0]!, atc[1]!, 0x0f, 0, 0, 0, 0, 0]);
  return skA.concat(skB);
}

function padForMac(data: number[], padding: ArqcPadding): number[] {
  const d = data.slice();
  if (padding === 'm2') d.push(0x80);
  while (d.length % 8) d.push(0);
  return d;
}

const PAD_LABEL: Record<ArqcPadding, string> = {
  m1: 'ISO 9797-1 Method 1 (zeros)',
  m2: 'ISO 9797-1 Method 2 (80 then zeros)',
};

export function generateArqc(input: ArqcInput): ArqcResult {
  const trace: TraceStep[] = [];
  let udk: number[];
  if (input.keyIsUdk) {
    udk = exactHex(input.keyHex, 16, 'UDK');
    trace.push({ label: 'UDK (supplied)', value: bytesToHex(udk) });
  } else {
    const option = input.derivation ?? 'A';
    const y = udkInputY(input.pan, input.psn, option);
    udk = deriveUdk(input.keyHex, input.pan, input.psn, option);
    trace.push({ label: 'IMK', value: bytesToHex(hexToBytes(input.keyHex)), note: `KCV ${calcKcv(input.keyHex, 'des')}` });
    if (y.sha1) trace.push({ label: 'SHA-1 of PAN ‖ PSN (Option B)', value: y.sha1 });
    trace.push({ label: `Y = ${y.how}`, value: y.y });
    trace.push({ label: `UDK = TDES(IMK, Y) ‖ TDES(IMK, Y ⊕ FF…), odd parity: EMV Option ${option}`, value: bytesToHex(udk), note: `KCV ${calcKcv(bytesToHex(udk), 'des')}` });
  }
  const udkKcv = calcKcv(bytesToHex(udk), 'des');

  let sessionKey: number[];
  if (input.sessionMethod === 'emv-csk') {
    sessionKey = deriveCsk(udk, input.atc);
    trace.push({ label: 'Session key = EMV CSK(UDK, ATC)', value: bytesToHex(sessionKey), note: `ATC ${normalizeHex(input.atc).toUpperCase()} · KCV ${calcKcv(bytesToHex(sessionKey), 'des')}` });
  } else {
    sessionKey = udk;
    trace.push({ label: 'Session key = UDK (no session-key derivation)', value: bytesToHex(sessionKey) });
  }
  const skKcv = calcKcv(bytesToHex(sessionKey), 'des');

  let data: number[];
  try { data = Array.from(hexToBytes(input.dataHex)); } catch (e) { throw new Error(`Transaction data: ${(e as Error).message}`); }
  if (!data.length) throw new Error('Transaction data is empty.');
  let paddedBytes: number[];
  if (input.dataIsPadded) {
    if (data.length % 8) throw new Error(`Transaction data marked as already padded must be a multiple of 8 bytes; got ${data.length} bytes.`);
    paddedBytes = data;
  } else {
    paddedBytes = padForMac(data, input.padding);
  }
  const padded = bytesToHex(paddedBytes);
  const arqc = bytesToHex(retailMac(sessionKey, paddedBytes));
  trace.push({ label: 'Transaction data', value: bytesToHex(data), note: `${data.length} bytes` });
  if (input.dataIsPadded) trace.push({ label: 'Padded: supplied already padded, used as is', value: padded, note: `the ${PAD_LABEL[input.padding]} choice is not applied` });
  else trace.push({ label: `Padded: ${PAD_LABEL[input.padding]}`, value: padded, note: paddedBytes.length === data.length ? 'already a multiple of 8 bytes; nothing added' : undefined });
  trace.push({ label: 'ARQC = Retail-MAC(SK, padded)', value: arqc });

  const result: ArqcResult = {
    udk: bytesToHex(udk), udkKcv, sessionKey: bytesToHex(sessionKey), sessionKeyKcv: skKcv,
    paddedData: padded, arqc, trace,
  };

  let received: string | undefined;
  if (input.expectedArqc && input.expectedArqc.trim()) {
    received = bytesToHex(exactHex(input.expectedArqc, 8, 'ARQC to verify'));
    if (received === arqc) {
      result.verdict = 'match';
    } else {
      result.verdict = 'mismatch';
      result.diagnosis = diagnose(input, received);
    }
  } else {
    result.verdict = 'generated';
  }

  if (input.arc && input.arc.trim()) {
    const r = generateArpc({ sessionKey: bytesToHex(sessionKey), arqc: received ?? arqc, method: 'm1', arc: input.arc });
    result.arpc = r.arpc;
    trace.push({ label: `ARPC method 1 over the ${received ? 'received ARQC (the ARQC to verify)' : 'computed ARQC'}: TDES(SK, ARQC ⊕ (ARC ‖ 00…))`, value: r.arpc, note: `ARQC ${received ?? arqc} · ARC ${normalizeHex(input.arc).toUpperCase()}` });
  }
  return result;
}

// ---------------------------------------------------------------- ARPC

export interface ArpcInput {
  /** The AC session key (16 bytes hex) the ARPC is computed with. */
  sessionKey: string;
  /** The ARQC as received in the authorisation request (8 bytes). */
  arqc: string;
  method: ArpcMethod;
  /** Method 1: Authorisation Response Code, 2 bytes (e.g. 3030 = ASCII "00"). */
  arc?: string;
  /** Method 2: Card Status Update, 4 bytes. */
  csu?: string;
  /** Method 2: proprietary authentication data, 0 to 8 bytes. */
  pad?: string;
}

export interface ArpcResult {
  /** 8 bytes (method 1) or 4 bytes (method 2). */
  arpc: string;
  /** The value of tag 91: ARPC ‖ ARC (method 1) or ARPC ‖ CSU ‖ PAD (method 2). */
  issuerAuthData: string;
  trace: TraceStep[];
}

/** Authorisation Response Cryptogram, EMV Book 2 §8.2.1 (method 1) and §8.2.2 (method 2). */
export function generateArpc(input: ArpcInput): ArpcResult {
  const sk = exactHex(input.sessionKey, 16, 'Session key');
  const arqc = exactHex(input.arqc, 8, 'ARQC');
  const trace: TraceStep[] = [{ label: 'ARQC (as received)', value: bytesToHex(arqc) }];
  if (input.method === 'm1') {
    const arc = exactHex(input.arc ?? '', 2, 'ARC');
    const block = [arc[0]!, arc[1]!, 0, 0, 0, 0, 0, 0];
    const x = arqc.map((b, i) => b ^ block[i]!);
    const arpc = bytesToHex(tdesEncryptBlock(sk, x));
    trace.push(
      { label: 'ARC ‖ 00 00 00 00 00 00', value: bytesToHex(block) },
      { label: 'ARQC ⊕ (ARC ‖ 00…)', value: bytesToHex(x) },
      { label: 'ARPC = TDES(SK, ARQC ⊕ (ARC ‖ 00…)): method 1, 8 bytes', value: arpc },
      { label: 'Tag 91 = ARPC ‖ ARC', value: arpc + bytesToHex(arc) },
    );
    return { arpc, issuerAuthData: arpc + bytesToHex(arc), trace };
  }
  const csu = exactHex(input.csu ?? '', 4, 'CSU');
  let pad: number[];
  try { pad = Array.from(hexToBytes(input.pad ?? '')); } catch (e) { throw new Error(`Proprietary authentication data: ${(e as Error).message}`); }
  if (pad.length > 8) throw new Error(`Proprietary authentication data is 0 to 8 bytes; got ${pad.length}.`);
  const msg = arqc.concat(csu, pad);
  const padded = padForMac(msg, 'm2');
  const mac = bytesToHex(retailMac(sk, padded));
  const arpc = mac.slice(0, 8);
  const iad = arpc + bytesToHex(csu) + bytesToHex(pad);
  trace.push(
    { label: 'CSU (Card Status Update)', value: bytesToHex(csu) },
    ...(pad.length ? [{ label: 'Proprietary authentication data', value: bytesToHex(pad) }] : []),
    { label: 'MAC input = ARQC ‖ CSU' + (pad.length ? ' ‖ PAD' : '') + ', ISO 9797-1 Method 2 padding', value: bytesToHex(padded) },
    { label: 'Retail-MAC(SK, …)', value: mac },
    { label: 'ARPC = leftmost 4 bytes: method 2', value: arpc },
    { label: 'Tag 91 = ARPC ‖ CSU' + (pad.length ? ' ‖ PAD' : ''), value: iad },
  );
  return { arpc, issuerAuthData: iad, trace };
}

/**
 * Card Status Update bits, as coded in EMV Book 3 Annex C10, Table CCD 11
 * (the published Common Core Definitions; Visa's own VIS coding is not public).
 */
export function describeCsu(csuHex: string): { k: string; v: string; set: boolean }[] {
  const b = exactHex(csuHex, 4, 'CSU');
  const b1 = b[0]!, b2 = b[1]!;
  const counters = ['do not update offline counters', 'set offline counters to upper offline limits', 'reset offline counters to zero', 'add transaction to offline counter'][b2 & 3]!;
  return [
    { k: 'Byte 1 bit 8', v: 'proprietary authentication data included', set: !!(b1 & 0x80) },
    { k: 'Byte 1 bits 4–1', v: `PIN try counter value ${b1 & 0x0f} (used only with "update PIN try counter")`, set: (b1 & 0x0f) !== 0 },
    { k: 'Byte 2 bit 8', v: 'issuer approves online transaction', set: !!(b2 & 0x80) },
    { k: 'Byte 2 bit 7', v: 'card block', set: !!(b2 & 0x40) },
    { k: 'Byte 2 bit 6', v: 'application block', set: !!(b2 & 0x20) },
    { k: 'Byte 2 bit 5', v: 'update PIN try counter', set: !!(b2 & 0x10) },
    { k: 'Byte 2 bit 4', v: 'set go online on next transaction', set: !!(b2 & 0x08) },
    { k: 'Byte 2 bit 3', v: 'CSU created by a proxy for the issuer', set: !!(b2 & 0x04) },
    { k: 'Byte 2 bits 2–1', v: `update counters: ${counters}`, set: (b2 & 3) !== 0 },
    { k: 'Byte 3', v: 'RFU', set: b[2] !== 0 },
    { k: 'Byte 4', v: `issuer-discretionary ${bytesToHex([b[3]!])}`, set: b[3] !== 0 },
  ];
}

// ---------------------------------------------------------------- diagnosis

/** Auto-diagnosis: retry common mistakes, report any that match. */
function diagnose(input: ArqcInput, expected: string): string[] {
  const found: string[] = [];
  const otherMethod = (i: ArqcInput): ArqcInput => ({ ...i, sessionMethod: i.sessionMethod === 'emv-csk' ? 'udk' : 'emv-csk' });
  const otherPad = (i: ArqcInput): ArqcInput => ({ ...i, padding: i.padding === 'm2' ? 'm1' : 'm2' });
  const variants: { label: string; mut: (i: ArqcInput) => ArqcInput }[] = [
    { label: 'the other session-key method were used (EMV CSK ↔ SK = UDK)', mut: otherMethod },
    { label: 'the other padding method were used (ISO 9797-1 Method 1 zeros ↔ Method 2 80…)', mut: otherPad },
    { label: 'both the other session-key method and the other padding method were used (for example Visa CVN 10 instead of CVN 18)', mut: (i) => otherPad(otherMethod(i)) },
    { label: 'the padding already present at the end of the data (80 00… or 00…) were removed first, or the data were marked as already padded', mut: (i) => ({ ...i, dataHex: stripTrailingPad(i.dataHex), dataIsPadded: false }) },
    { label: 'the ATC bytes were byte-swapped', mut: (i) => ({ ...i, atc: swapBytes(i.atc) }) },
  ];
  if (!input.keyIsUdk) variants.push({ label: `the card key were derived with Option ${(input.derivation ?? 'A') === 'A' ? 'B' : 'A'}`, mut: (i) => ({ ...i, derivation: (i.derivation ?? 'A') === 'A' ? 'B' : 'A' }) });
  for (const v of variants) {
    try {
      const alt = v.mut({ ...input, expectedArqc: '', arc: '' });
      const r = generateArqc(alt);
      if (r.arqc === expected) found.push(`Matches if ${v.label}. This is a hint, not proof of the cause.`);
    } catch { /* skip */ }
  }
  if (!found.length) found.push('No common-mistake variant reproduced the expected ARQC. Check the CVN/data element order, key value, or PAN/PSN.');
  return found;
}

/** Remove trailing 00 bytes and one 80 marker before them, byte-aligned. */
function stripTrailingPad(hex: string): string {
  const b = Array.from(hexToBytes(hex));
  let n = b.length;
  while (n > 0 && b[n - 1] === 0) n--;
  if (n > 0 && b[n - 1] === 0x80) n--;
  return bytesToHex(b.slice(0, n));
}

function swapBytes(hex: string): string {
  return bytesToHex(Array.from(hexToBytes(hex)).reverse());
}
