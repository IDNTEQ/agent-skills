/** Card security values: CVV, PIN blocks, PVV, ARQC / ARPC. */
import type { Command } from '../common/cli';
import { UsageError } from '../common/cli';
import { calcCvv } from '../../vendor/idnteq/cvv';
import { buildPinBlock, decodePinBlock, type PinFormat } from '../../vendor/idnteq/pinblock';
import { calcPvv, verifyPvv } from '../../vendor/idnteq/pvv';
import { generateArqc, generateArpc, describeCsu, ARQC_PROFILES, type UdkOption, type SessionKeyMethod, type ArqcPadding, type ArpcMethod } from '../../vendor/idnteq/arqc';
import { pick, digits } from './util';

const PROFILE_IDS = ARQC_PROFILES.map((p) => p.id);

export const cardSecCommands: Command[] = [
  {
    name: 'cvv',
    summary: 'CVV / CVC (magstripe CVV1, CVV2, iCVV) from a CVK pair, PAN, expiry and service code, with each step',
    options: {
      cvk: { desc: 'CVK pair, hex: 16 bytes (CVK-A || CVK-B), or 8 bytes used as both halves' },
      pan: { desc: 'PAN, 8-19 digits' },
      expiry: { desc: 'Expiry, 4 digits in the order the scheme uses (YYMM is common)' },
      service: { desc: 'Service code, 3 digits (track service code for CVV1; 000 for CVV2; 999 for iCVV)' },
      kind: { desc: 'Sets the service code by convention: cvv2 = 000, icvv = 999', choices: ['cvv1', 'cvv2', 'icvv'] },
    },
    details: 'Method: PAN || expiry || service code, zero-padded to 32 digits, split in two blocks; DES(A) the first, XOR the second, DES(A) / DES-1(B) / DES(A), decimalise, first 3 digits.',
    examples: ['cvv --cvk 0123456789ABCDEFFEDCBA9876543210 --pan 4123456789012345 --expiry 8701 --service 101'],
    run(a) {
      const kind = a.str('kind');
      let service = a.str('service');
      if (kind === 'cvv2') service = service ?? '000';
      if (kind === 'icvv') service = service ?? '999';
      if (!service) throw new UsageError('missing --service (or --kind cvv2 / icvv)');
      return calcCvv(a.need('cvk'), a.need('pan'), a.need('expiry'), service);
    },
  },
  {
    name: 'pin-block-build',
    summary: 'Build an ISO 9564 PIN block (formats 0, 1, 2, 3, 4) and optionally encrypt it under a test PIN key',
    options: {
      format: { desc: 'ISO 9564-1 format', choices: ['0', '1', '2', '3', '4'], default: '0' },
      pin: { desc: 'PIN, 4-12 digits' },
      pan: { desc: 'PAN (formats 0, 3, 4)' },
      fill: { desc: 'Fill digits for formats 1 and 3, or the 16 random hex digits of format 4; random when omitted' },
      key: { desc: 'Test PIN key: DES/TDES 8/16/24 bytes (formats 0-3) or AES 16/24/32 (format 4)' },
    },
    details: `
Formats 0 and 3 XOR the PIN field with the 12 rightmost PAN digits before the check digit;
format 4 (AES) is E(K, E(K, PIN field) XOR PAN field). Output: pinField, panField, clearBlock,
fillUsed and, with --key, encrypted (format 4 also intermediateA / intermediateB).`,
    examples: ['pin-block-build --format 0 --pin 1234 --pan 43219876543210987', 'pin-block-build --format 4 --pin 1234 --pan 432198765432109870 --key 00112233445566778899AABBCCDDEEFF'],
    run(a) {
      const format = Number(pick(a.str('format'), ['0', '1', '2', '3', '4'] as const, 'format', '0')) as PinFormat;
      const pan = a.str('pan');
      return buildPinBlock({ format, pin: a.need('pin'), pan: pan === undefined ? undefined : digits(pan), fill: a.str('fill'), keyHex: a.str('key') });
    },
  },
  {
    name: 'pin-block-decode',
    summary: 'Decode an ISO 9564 PIN block (clear, or encrypted with --key) back to the PIN, with structure checks',
    args: '<block-hex>',
    options: {
      pan: { desc: 'PAN (needed for formats 0, 3, 4)' },
      key: { desc: 'Test PIN key when the block is encrypted' },
    },
    details: 'Output: format, pin, pinLength, fill, pinField, panField, clearBlock and problems[] (a decode with problems is not a valid PIN block: wrong PAN, wrong key or another format).',
    examples: ['pin-block-decode 0412AC89ABCDEF67 --pan 43219876543210987'],
    run(a) {
      const pan = a.str('pan');
      return decodePinBlock({ blockHex: a.pos(0, 'PIN block'), pan: pan === undefined ? undefined : digits(pan), keyHex: a.str('key') });
    },
  },
  {
    name: 'pvv',
    summary: 'Generate or verify a Visa PVV (PIN verification value) with the decimalisation steps',
    options: {
      pvk: { desc: 'PVK pair (PVK-A || PVK-B), hex, 16 bytes (or 24-byte TDES key)' },
      pan: { desc: 'PAN, 12-19 digits' },
      pvki: { desc: 'PVK index, 1 digit', default: '1' },
      pin: { desc: 'PIN, 4-12 digits (the first 4 are used)' },
      verify: { desc: 'A PVV to check against (4 digits); output then has match: true/false' },
    },
    details: 'TSP = 11 rightmost PAN digits before the check digit || PVKI || first 4 PIN digits; TDES-encrypt under the PVK; decimal digits left to right, then A-F minus 10 if fewer than 4.',
    examples: ['pvv --pvk 0123456789ABCDEFFEDCBA9876543210 --pan 4123456789012345 --pvki 1 --pin 1234'],
    run(a) {
      const args = [a.need('pvk'), a.need('pan'), a.str('pvki', '1')!, a.need('pin')] as const;
      const v = a.str('verify');
      return v === undefined ? calcPvv(...args) : verifyPvv(...args, v);
    },
  },
  {
    name: 'arqc',
    summary: 'Generate or verify an ARQC / TC / AAC (EMV application cryptogram) with every derivation step and a diagnosis on mismatch',
    options: {
      key: { desc: 'Issuer master key (IMK-AC, 16 bytes hex); with --udk the card key (UDK) instead' },
      udk: { desc: '--key is already the UDK (card master key): no derivation from PAN/PSN', type: 'flag' },
      pan: { desc: 'PAN (for the UDK derivation)' },
      psn: { desc: 'PAN sequence number, 2 digits (00 when the card has none)', default: '00' },
      atc: { desc: 'ATC (tag 9F36), 2 bytes hex; used by the EMV session key' },
      data: { desc: 'Transaction data, hex, already concatenated in the order the cryptogram version defines (e.g. 9F02 9F03 9F1A 95 5F2A 9A 9C 9F37 82 9F36 9F10 parts)' },
      profile: { desc: 'Preset of derivation, session key, padding, ARPC method', choices: PROFILE_IDS },
      derivation: { desc: 'UDK derivation option (EMV Book 2 A1.4)', choices: ['A', 'B'] },
      session: { desc: 'Session key: emv-csk (EMV common session key, Book 2 A1.3) or udk (none)', choices: ['emv-csk', 'udk'] },
      padding: { desc: 'ISO 9797-1 padding method', choices: ['m1', 'm2'] },
      padded: { desc: 'The data already carries its padding (multiple of 8 bytes)', type: 'flag' },
      expected: { desc: 'ARQC to verify (8 bytes hex); output gets verdict and a diagnosis on mismatch' },
      arc: { desc: 'Authorisation response code (2 bytes hex, e.g. 3030 = "00") to compute an ARPC method 1' },
    },
    details: `
Profiles: ${ARQC_PROFILES.map((p) => `${p.id} (${p.label}: derivation ${p.derivation}, session ${p.sessionMethod}, padding ${p.padding}, ARPC ${p.arpc})`).join('; ')}.
Without --profile the defaults are derivation A, session emv-csk, padding m2; explicit options
override the profile. The transaction data and its order are defined by the cryptogram version
(CVN) of the card's issuer; the tool does not assemble it.
Output: udk, udkKcv, sessionKey, sessionKeyKcv, paddedData, arqc, verdict (match / mismatch /
generated), arpc (with --arc), trace[] (every step) and diagnosis[] (variations that would match).`,
    examples: ['arqc --profile visa-cvn10 --key 0123456789ABCDEFFEDCBA9876543210 --pan 4000000000000002 --psn 00 --atc 0001 --data 00000000100000000000000008400000000000084023120500AABBCCDD'],
    run(a) {
      const profile = a.str('profile') ? ARQC_PROFILES.find((p) => p.id === a.str('profile')) : undefined;
      const derivation = pick(a.str('derivation'), ['A', 'B'] as const, 'derivation', profile?.derivation ?? 'A') as UdkOption;
      const sessionMethod = pick(a.str('session'), ['emv-csk', 'udk'] as const, 'session', profile?.sessionMethod ?? 'emv-csk') as SessionKeyMethod;
      const padding = pick(a.str('padding'), ['m1', 'm2'] as const, 'padding', profile?.padding ?? 'm2') as ArqcPadding;
      const keyIsUdk = a.flag('udk');
      const atc = a.str('atc') ?? '';
      if (sessionMethod === 'emv-csk' && !atc) throw new UsageError('missing --atc (the EMV session key is derived from the ATC)');
      if (!keyIsUdk && !a.str('pan')) throw new UsageError('missing --pan (needed to derive the UDK; use --udk if --key is the card key)');
      const r = generateArqc({
        keyHex: a.need('key'),
        keyIsUdk,
        pan: digits(a.str('pan') ?? ''),
        psn: a.str('psn', '00')!,
        derivation,
        atc,
        dataHex: a.need('data'),
        dataIsPadded: a.flag('padded'),
        sessionMethod,
        padding,
        expectedArqc: a.str('expected'),
        arc: a.str('arc'),
      });
      return { settings: { profile: profile?.id, derivation, sessionMethod, padding }, ...r };
    },
  },
  {
    name: 'arpc',
    summary: 'Compute an ARPC (EMV Book 2 §8.2 method 1 or 2) from the session key and the ARQC',
    options: {
      'session-key': { desc: 'AC session key, 16 bytes hex (from the arqc command)' },
      arqc: { desc: 'ARQC as received, 8 bytes hex' },
      method: { desc: 'Method 1 (ARC) or 2 (CSU)', choices: ['m1', 'm2'], default: 'm1' },
      arc: { desc: 'Method 1: authorisation response code, 2 bytes hex (3030 = "00")' },
      csu: { desc: 'Method 2: card status update, 4 bytes hex' },
      pad: { desc: 'Method 2: proprietary authentication data, 0-8 bytes hex' },
    },
    details: 'Output: arpc, issuerAuthData (the value of tag 91), trace[]; for method 2 also the CSU bits.',
    examples: ['arpc --session-key 0123456789ABCDEFFEDCBA9876543210 --arqc 1122334455667788 --method m1 --arc 3030'],
    run(a) {
      const method = pick(a.str('method'), ['m1', 'm2'] as const, 'method', 'm1') as ArpcMethod;
      const r = generateArpc({ sessionKey: a.need('session-key'), arqc: a.need('arqc'), method, arc: a.str('arc'), csu: a.str('csu'), pad: a.str('pad') });
      return method === 'm2' ? { ...r, csuBits: describeCsu(a.need('csu')) } : r;
    },
  },
];
