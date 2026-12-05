/** Keys and symmetric crypto: KCV, encrypt/decrypt, MAC, hash, raw RSA, TR-31 key blocks, DUKPT. */
import type { Command } from '../common/cli';
import { UsageError } from '../common/cli';
import { calcKcv, combineKeyComponents, computeMac, runSymCrypt, describeParity, type Algo, type Mode, type PadMethod, type MacType } from '../../vendor/idnteq/crypto';
import { aesCmacKcv, cmac } from '../../vendor/idnteq/cmac';
import { hexToBytes, bytesToHex, normalizeHex } from '../../vendor/idnteq/hex';
import { hashHex } from '../../vendor/idnteq/hash';
import { rsaModExp } from '../../vendor/idnteq/rsa';
import { parseTr31Header, unwrapTr31, wrapTr31, tr31Kcv, type Tr31Header } from '../../vendor/idnteq/tr31';
import { tdesDukpt, aesDukpt, aesWorkingTypes, AES_DUKPT_KEY_TYPES, type AesDukptKeyType } from '../../vendor/idnteq/dukpt';
import { USAGES, VERSIONS, ALGORITHMS, MODES, EXPORTABILITY, OPTIONAL_BLOCKS } from './tr31-names';
import { pick } from './util';

const ALGOS = ['des', 'aes'] as const;
const MODES_ = ['ecb', 'cbc'] as const;
const PADS = ['none', 'pkcs7', 'm1', 'm2'] as const;

const byteLen = (hex: string) => hexToBytes(hex).length;

/** des for 8/16/24-byte keys unless --algo says otherwise; aes for 32. */
function algoFor(keyHex: string, given: string | undefined): Algo {
  if (given !== undefined) return pick(given, ALGOS, 'algo', 'des');
  return byteLen(keyHex) === 32 ? 'aes' : 'des';
}

function kcvBoth(keyHex: string, algo: Algo) {
  if (algo === 'des') return { kcv: calcKcv(keyHex, 'des') };
  return { kcv: calcKcv(keyHex, 'aes'), kcvCmac: aesCmacKcv(Array.from(hexToBytes(keyHex))) };
}

function explainHeader(h: Tr31Header) {
  const kv = h.versionNumber === '00' ? 'not used' : /^c[0-9]$/.test(h.versionNumber) ? `component ${h.versionNumber[1]} of a key` : `version ${h.versionNumber}`;
  return {
    version: { value: h.version, meaning: VERSIONS[h.version] ?? 'unknown version' },
    length: h.length,
    usage: { value: h.usage, meaning: USAGES[h.usage] ?? (/^\d/.test(h.usage) ? 'numeric: proprietary' : 'not in the TR-31 / X9.143 lists') },
    algorithm: { value: h.algorithm, meaning: ALGORITHMS[h.algorithm] ?? 'not in the TR-31 / X9.143 lists' },
    mode: { value: h.mode, meaning: MODES[h.mode] ?? (/^\d/.test(h.mode) ? 'numeric: proprietary' : 'not in the TR-31 / X9.143 lists') },
    keyVersionNumber: { value: h.versionNumber, meaning: kv },
    exportability: { value: h.exportability, meaning: EXPORTABILITY[h.exportability] ?? 'not in the TR-31 / X9.143 lists' },
    optionalBlockCount: h.blockCount,
    reserved: { value: h.reserved, meaning: h.reserved === '00' ? 'not used' : h.reserved[0] === '1' ? 'key context: storage only' : h.reserved[0] === '2' ? 'key context: key exchange only' : 'reserved' },
    optionalBlocks: h.blocks.map((b) => ({ id: b.id, meaning: OPTIONAL_BLOCKS[b.id] ?? (/^\d/.test(b.id) ? 'numeric: proprietary' : 'not in the TR-31 / X9.143 lists'), data: b.data, offset: b.offset })),
    header: h.text,
  };
}

/** Optional blocks for tr31-build: JSON [{"id":"KS","data":"..."}] or "ID=DATA" items separated by commas. */
function parseBlocks(v: string | undefined): { id: string; data: string }[] {
  if (!v || !v.trim()) return [];
  const t = v.trim();
  if (t.startsWith('[')) {
    try {
      const j = JSON.parse(t) as { id: string; data: string }[];
      return j.map((b) => ({ id: String(b.id), data: String(b.data) }));
    } catch (e) {
      throw new UsageError(`--blocks: invalid JSON: ${(e as Error).message}`);
    }
  }
  return t.split(',').map((item) => {
    const i = item.indexOf('=');
    if (i !== 2) throw new UsageError(`--blocks: expected ID=DATA with a 2-character ID, got "${item}"`);
    return { id: item.slice(0, 2), data: item.slice(3) };
  });
}

export const keyCommands: Command[] = [
  {
    name: 'kcv',
    summary: 'Key check value of a key, or of each component and the combined (XOR) key, with parity',
    args: '<key-or-component-hex>...',
    options: {
      algo: { desc: 'Cipher of the key; default des for 8/16/24-byte keys, aes for 32 bytes', choices: ALGOS },
    },
    details: `
One argument: the KCV of that key. Several: the KCV of each component, the combined key
(components XORed) and its KCV.
DES/TDES KCV = first 3 bytes of TDES-encrypting 8 zero bytes.
AES: kcv = first 3 bytes of AES-encrypting 16 bytes of 01 (as the idnteq.net KCV calculator);
kcvCmac = first 3 bytes of AES-CMAC over 16 zero bytes (X9.24-1:2017 / TR-31 KCV).
Parity: each byte's parity; DES keys normally have odd parity on every byte.`,
    examples: ['kcv 0123456789ABCDEFFEDCBA9876543210', 'kcv 11111111111111111111111111111111 22222222222222222222222222222222', 'kcv 000102030405060708090A0B0C0D0E0F --algo aes'],
    run(a) {
      const parts = a.rest(0).filter((p) => normalizeHex(p).length);
      if (!parts.length) throw new UsageError('missing key');
      const algo = algoFor(parts[0]!, a.str('algo'));
      const desc = (k: string) => {
        const p = describeParity(k);
        return { key: normalizeHex(k).toUpperCase(), bytes: byteLen(k), ...kcvBoth(k, algo), ...(algo === 'des' ? { oddParity: p.every((b) => b.parity === 'odd') } : {}) };
      };
      if (parts.length === 1) return { algo, ...desc(parts[0]!) };
      const combined = combineKeyComponents(parts);
      return { algo, components: parts.map(desc), combined: desc(combined) };
    },
  },
  ...(['encrypt', 'decrypt'] as const).map(
    (op): Command => ({
      name: op,
      summary: `${op === 'encrypt' ? 'Encrypt' : 'Decrypt'} hex data with DES / TDES / AES in ECB or CBC mode`,
      options: {
        key: { desc: 'Key, hex (DES 8, TDES 16/24, AES 16/24/32 bytes)' },
        data: { desc: 'Data, hex' },
        algo: { desc: 'Cipher; default des for 8/16/24-byte keys, aes for 32', choices: ALGOS },
        mode: { desc: 'Mode', choices: MODES_, default: 'ecb' },
        iv: { desc: 'IV for CBC, hex (default all zeros)' },
        pad: { desc: `Padding ${op === 'encrypt' ? 'added before encrypting' : 'removed after decrypting'}: none, PKCS#7, ISO 9797-1 method 1 (zeros) or 2 (80 00..)`, choices: PADS, default: 'none' },
      },
      details: 'With --pad none the data must be a whole number of blocks (8 bytes DES/TDES, 16 bytes AES). Output: result hex and the KCV of the key.',
      examples: [`${op} --key 0123456789ABCDEFFEDCBA9876543210 --data 0000000000000000`, `${op} --key 000102030405060708090A0B0C0D0E0F --algo aes --mode cbc --iv 00000000000000000000000000000000 --data 00112233445566778899AABBCCDDEEFF`],
      run(a) {
        const keyHex = a.need('key');
        const algo = algoFor(keyHex, a.str('algo'));
        const r = runSymCrypt({
          algo,
          mode: pick(a.str('mode'), MODES_, 'mode', 'ecb') as Mode,
          pad: pick(a.str('pad'), PADS, 'pad', 'none') as PadMethod,
          keyHex,
          ivHex: a.str('iv', '') ?? '',
          dataHex: a.str('data') ?? a.pos(0, '--data'),
          decrypt: op === 'decrypt',
        });
        return { algo, result: r.hex, kcv: r.kcv };
      },
    }),
  ),
  {
    name: 'mac',
    summary: 'MAC: ISO 9797-1 algorithm 1 (CBC-MAC), X9.19 retail MAC (alg. 3), AES-CMAC or TDES-CMAC',
    options: {
      key: { desc: 'Key, hex' },
      data: { desc: 'Message, hex' },
      type: { desc: 'Algorithm', choices: ['retail', 'iso9797-1-alg1', 'aes-cmac', 'tdes-cmac'], default: 'retail' },
      pad: { desc: 'Padding for the DES MACs: none, ISO 9797-1 method 1 (zeros) or 2 (80 00..)', choices: ['none', 'm1', 'm2'], default: 'm1' },
    },
    details: `
retail: ISO 9797-1 MAC algorithm 3 / ANSI X9.19, 16-byte key (K1 || K2).
iso9797-1-alg1: CBC-MAC with DES/TDES (8, 16 or 24-byte key).
aes-cmac: NIST SP 800-38B with an AES key; tdes-cmac: the same with a TDES key. CMAC pads itself.
Output: the full MAC (8 bytes DES, 16 bytes AES); truncate as the protocol requires.`,
    examples: ['mac --key 0123456789ABCDEFFEDCBA9876543210 --data 4E6F77206973207468652074696D6520666F7220616C6C20 --type retail --pad m1'],
    run(a) {
      const keyHex = a.need('key');
      const dataHex = a.str('data') ?? a.pos(0, '--data');
      const type = pick(a.str('type'), ['retail', 'iso9797-1-alg1', 'aes-cmac', 'tdes-cmac'] as const, 'type', 'retail');
      if (type === 'tdes-cmac') {
        const key = Array.from(hexToBytes(keyHex));
        if (![8, 16, 24].includes(key.length)) throw new Error(`TDES-CMAC key must be 8, 16 or 24 bytes (got ${key.length}).`);
        return { type, mac: bytesToHex(cmac('tdes', key, hexToBytes(dataHex))) };
      }
      const pad = pick(a.str('pad'), ['none', 'm1', 'm2'] as const, 'pad', 'm1');
      return { type, ...(type === 'aes-cmac' ? {} : { pad }), mac: computeMac(type as MacType, keyHex, dataHex, pad) };
    },
  },
  {
    name: 'hash',
    summary: 'SHA-1 and SHA-256 of hex data',
    args: '<hex>',
    options: { alg: { desc: 'Only this algorithm', choices: ['sha1', 'sha256'] } },
    details: 'Input is hex (bytes), not text. Empty input is the hash of no bytes.',
    examples: ['hash 616263'],
    async run(a) {
      const hex = a.optPos(0) ?? '';
      const alg = a.str('alg');
      const out: Record<string, string> = {};
      if (!alg || alg === 'sha1') out.sha1 = await hashHex('SHA-1', hex);
      if (!alg || alg === 'sha256') out.sha256 = await hashHex('SHA-256', hex);
      return out;
    },
  },
  {
    name: 'rsa',
    summary: 'Raw RSA: data ^ exponent mod modulus (recover an EMV certificate, check a signature)',
    options: {
      data: { desc: 'Data / signature, hex (must be smaller than the modulus)' },
      exp: { desc: 'Exponent, hex (03 or 010001 for EMV public keys)', default: '03' },
      mod: { desc: 'Modulus, hex' },
    },
    examples: ['rsa --data <cert-hex> --exp 03 --mod <ca-modulus-hex>'],
    run(a) {
      return rsaModExp(a.need('data'), a.str('exp', '03')!, a.need('mod'));
    },
  },
  {
    name: 'tr31-decode',
    summary: 'Decode a TR-31 / ANSI X9.143 key block header; with a KBPK, verify the MAC and unwrap the key',
    args: '<key-block>',
    options: {
      kbpk: { desc: 'Key block protection key, hex (versions A/C: DES/TDES 8/16/24 bytes, B: TDES 16/24, D: AES 16/24/32)' },
    },
    details: `
Versions A and C (key variant binding), B (TDES key derivation binding) and D (AES key derivation
binding) are unwrapped. The clear key is returned only when the MAC verifies.
Output: header fields with their meanings (key usage, algorithm, mode of use, exportability,
optional blocks); with --kbpk also kbek/kbak (derived keys), macOk, key, keyBits, padding, the
key's KCV and the KBPK's KCV.`,
    examples: ['tr31-decode A0072P0TE00E0000F5161ED902807AF26F1D62263644BD24192FDB3193C730301CEE8701 --kbpk 89E88CF7931444F334BD7547FC3F380C'],
    run(a) {
      const block = a.pos(0, 'key block').trim();
      const kbpk = a.str('kbpk');
      if (!kbpk) return { header: explainHeader(parseTr31Header(block)) };
      const r = unwrapTr31(block, kbpk);
      return {
        header: explainHeader(r.header),
        kbpkKcv: r.kbpkKcv,
        kbek: r.kbek,
        kbak: r.kbak,
        encryptedKeyData: r.encrypted,
        mac: r.mac,
        computedMac: r.computedMac,
        macOk: r.macOk,
        ...(r.macOk
          ? { clearKeyData: r.clearKeyData, keyBits: r.keyBits, key: r.key, padding: r.padding, keyKcv: r.key ? tr31Kcv(r.key, r.header.algorithm) : undefined }
          : { note: 'The MAC does not verify (wrong KBPK, or the block was changed): no key is shown.' }),
      };
    },
  },
  {
    name: 'tr31-build',
    summary: 'Wrap a key into a TR-31 / X9.143 key block (versions A, B, C, D) under a test KBPK',
    options: {
      kbpk: { desc: 'Key block protection key, hex' },
      key: { desc: 'Key to wrap, hex' },
      version: { desc: 'Key block version', choices: ['A', 'B', 'C', 'D'], default: 'D' },
      usage: { desc: 'Key usage, 2 characters (e.g. P0 PIN encryption, B0 BDK, K0 KEK, D0 data, M3 retail MAC)', default: 'P0' },
      algorithm: { desc: 'Algorithm: T (TDES), A (AES), D (DES)...', default: 'A for version D, else T' },
      mode: { desc: 'Mode of use: B, C, D, E, G, N, S, T, V, X, Y', default: 'E' },
      'key-version': { desc: 'Key version number, 2 characters', default: '00' },
      exportability: { desc: 'E (exportable under a trusted key), N (no), S (sensitive)', default: 'E' },
      reserved: { desc: 'Characters 15-16 (X9.143 key context)', default: '00' },
      blocks: { desc: 'Optional blocks: "ID=DATA,ID=DATA" or JSON [{"id":"KS","data":"..."}]; PB is added when needed' },
      padding: { desc: 'Padding bytes, hex (to reproduce a published block); random when omitted' },
      'mask-to': { desc: 'Pad as for a key of this many bytes, to hide the key length' },
    },
    details: 'Output: block (the key block), header, kbek, kbak, clearKeyData, padding, encrypted, mac.',
    examples: ['tr31-build --version B --usage P0 --algorithm T --mode E --kbpk DD7515F2BFC17F85CE48F3CA25CB21F6 --key 3F419E1CB7079442AA37474C2EFBF8B8'],
    run(a) {
      const version = pick(a.str('version'), ['A', 'B', 'C', 'D'] as const, 'version', 'D');
      const fields = {
        version,
        usage: (a.str('usage') ?? 'P0').toUpperCase(),
        algorithm: (a.str('algorithm') ?? (version === 'D' ? 'A' : 'T')).toUpperCase(),
        mode: (a.str('mode') ?? 'E').toUpperCase(),
        versionNumber: a.str('key-version') ?? '00',
        exportability: (a.str('exportability') ?? 'E').toUpperCase(),
        reserved: a.str('reserved') ?? '00',
        blocks: parseBlocks(a.str('blocks')),
      };
      const r = wrapTr31({ fields, kbpkHex: a.need('kbpk'), keyHex: a.need('key'), paddingHex: a.str('padding'), maskTo: a.int('mask-to') });
      return r;
    },
  },
  {
    name: 'dukpt',
    summary: 'DUKPT host-side keys from a BDK and KSN: TDES (X9.24-1) or AES (X9.24-3)',
    options: {
      bdk: { desc: 'Base derivation key, hex (TDES 16 bytes; AES 16/24/32 bytes)' },
      ksn: { desc: 'Key serial number, hex: 10 bytes = TDES DUKPT, 12 bytes = AES DUKPT' },
      working: { desc: 'AES DUKPT: type of the working keys', choices: Object.keys(AES_DUKPT_KEY_TYPES), default: 'same as the BDK' },
    },
    details: `
TDES (KSN 10 bytes): IPEK, the transaction key for the counter, the PIN / MAC request / MAC
response / data request / data response variants and the data encryption keys, each with KCV.
AES (KSN 12 bytes = initial key ID 8 bytes + counter 4 bytes): initial key, derivation key and the
working keys per usage (PIN, MAC generate/verify/both, data encrypt/decrypt/both, KEK).
Both list the derivation steps (one per counter bit set).`,
    examples: ['dukpt --bdk 0123456789ABCDEFFEDCBA9876543210 --ksn FFFF9876543210E00008', 'dukpt --bdk FEDCBA9876543210F1F1F1F1F1F1F1F1 --ksn 123456789012345600000001'],
    run(a) {
      const bdk = a.need('bdk');
      const ksn = a.need('ksn');
      const n = byteLen(ksn);
      if (n === 10) {
        if (a.str('working')) throw new UsageError('--working applies to AES DUKPT (12-byte KSN) only');
        return { scheme: 'TDES DUKPT (ANSI X9.24-1)', ...tdesDukpt(bdk, ksn) };
      }
      if (n === 12) {
        const bdkLen = byteLen(bdk);
        const def: AesDukptKeyType = bdkLen === 16 ? 'AES128' : bdkLen === 24 ? 'AES192' : 'AES256';
        const working = (a.str('working') ?? def) as AesDukptKeyType;
        if (!(working in AES_DUKPT_KEY_TYPES)) throw new UsageError(`--working must be one of: ${Object.keys(AES_DUKPT_KEY_TYPES).join(', ')}`);
        if (![16, 24, 32].includes(bdkLen)) throw new Error(`An AES DUKPT BDK is 16, 24 or 32 bytes; got ${bdkLen}.`);
        if (!aesWorkingTypes(bdkLen).includes(working)) throw new Error(`Working key type ${working} is longer than the ${bdkLen * 8}-bit BDK; choose one of ${aesWorkingTypes(bdkLen).join(', ')}.`);
        return { scheme: 'AES DUKPT (ANSI X9.24-3)', ...aesDukpt(bdk, ksn, working) };
      }
      throw new Error(`The KSN is ${n} bytes: TDES DUKPT uses 10 bytes, AES DUKPT 12 bytes.`);
    },
  },
];
