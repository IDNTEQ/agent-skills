/**
 * TR-31 / ANSI X9.143 key blocks: read the header and its optional blocks, unwrap a key block with
 * a key block protection key (KBPK) and wrap a key into one.
 *
 * Layout: a 16-character header (version, length, key usage, algorithm, mode of use, key version
 * number, exportability, number of optional blocks, reserved), the optional blocks, the encrypted
 * key data in hex and the MAC in hex. The clear key data is a 2-byte key length in bits, the key
 * and padding up to a whole number of cipher blocks.
 *
 *  - Versions A and C (key variant binding, TDES): encryption key = KBPK XOR 45…, MAC key = KBPK
 *    XOR 4D…; the key data is TDES-CBC encrypted with the first 8 header characters as IV, and the
 *    MAC is the leftmost 4 bytes of a TDES CBC-MAC over the header and the encrypted key data.
 *  - Version B (key derivation binding, TDES): both keys are derived with TDES-CMAC from the KBPK;
 *    the MAC is the 8-byte TDES-CMAC over the header and the clear key data, and is the CBC IV.
 *  - Version D (key derivation binding, AES): as B with AES-CMAC and a 16-byte MAC.
 *
 * Checked against the TR-31:2018 and X9.143:2021 examples (as reproduced in the psec and
 * openemv/tr31 test suites) and node:crypto in tr31.test.ts. Test keys only.
 */
import { EmvError } from './errors';
import { bytesToHex, hexToBytes, normalizeHex } from './hex';
import { cbcMac, symCrypt, calcKcv } from './crypto';
import { cmac, aesCmacKcv } from './cmac';

export type Tr31Version = 'A' | 'B' | 'C' | 'D';
export const TR31_VERSIONS: Tr31Version[] = ['A', 'B', 'C', 'D'];

/** Cipher block size and MAC length (bytes) per version. */
export const TR31_SPEC: Record<Tr31Version, { block: number; mac: number; kbpk: number[] }> = {
  A: { block: 8, mac: 4, kbpk: [8, 16, 24] },
  B: { block: 8, mac: 8, kbpk: [16, 24] },
  C: { block: 8, mac: 4, kbpk: [8, 16, 24] },
  D: { block: 16, mac: 16, kbpk: [16, 24, 32] },
};

export interface Tr31OptBlock {
  id: string;
  data: string;
  /** offset of the block in the key block (0-based character position). */
  offset: number;
  /** the block as it appears: ID, length and data. */
  raw: string;
}

export interface Tr31Header {
  version: string;
  /** the key block length stated in the header (characters). */
  length: number;
  usage: string;
  algorithm: string;
  mode: string;
  versionNumber: string;
  exportability: string;
  blockCount: number;
  /** characters 15–16: reserved in TR-31; in X9.143 the first one is the key context. */
  reserved: string;
  blocks: Tr31OptBlock[];
  /** the header with its optional blocks. */
  text: string;
}

const PRINTABLE = /^[\x20-\x7E]*$/;
const err = (code: string, message: string, params: Record<string, string | number> = {}) => new EmvError(code, message, params);

/** The key block as typed, without surrounding white space. Spaces or line breaks inside are an error (a key block is one string). */
function clean(input: string): string {
  const s = input.trim();
  if (/\s/.test(s)) throw err('tr31.space', 'A key block is one string without spaces or line breaks.');
  if (!PRINTABLE.test(s)) throw err('tr31.notAscii', 'A key block is printable ASCII text.');
  return s;
}

function parseBlocks(s: string, count: number): { blocks: Tr31OptBlock[]; end: number } {
  const blocks: Tr31OptBlock[] = [];
  let i = 16;
  for (let n = 1; n <= count; n++) {
    const start = i;
    const id = s.slice(i, i + 2);
    if (!/^[0-9A-Za-z]{2}$/.test(id)) throw err('tr31.blockId', `Optional block ${n}: the ID at character ${i + 1} must be 2 letters or digits; got "${id}".`, { n, pos: i + 1, id });
    i += 2;
    let len: number;
    const l2 = s.slice(i, i + 2);
    if (!/^[0-9A-Fa-f]{2}$/.test(l2)) throw err('tr31.blockLen', `Optional block ${id}: the length "${l2}" is not valid hex.`, { id, v: l2 });
    i += 2;
    let headerLen = 4;
    if (l2 === '00') {
      // Extended length: 2 hex digits giving the number of length bytes, then the length.
      const ll = s.slice(i, i + 2);
      if (!/^[0-9A-Fa-f]{2}$/.test(ll) || parseInt(ll, 16) === 0) throw err('tr31.blockLen', `Optional block ${id}: the length "${ll}" is not valid hex.`, { id, v: ll });
      i += 2;
      const digits = parseInt(ll, 16) * 2;
      const lv = s.slice(i, i + digits);
      if (lv.length !== digits || !/^[0-9A-Fa-f]+$/.test(lv)) throw err('tr31.blockLen', `Optional block ${id}: the length "${lv}" is not valid hex.`, { id, v: lv });
      i += digits;
      headerLen = 6 + digits;
      len = parseInt(lv, 16);
    } else {
      len = parseInt(l2, 16);
    }
    if (len < headerLen) throw err('tr31.blockShort', `Optional block ${id}: its length (${len}) does not cover its own ID and length.`, { id, len });
    const data = s.slice(i, start + len);
    if (start + len > s.length) throw err('tr31.blockCut', `Optional block ${id} is cut short: it needs ${len} characters from position ${start + 1}.`, { id, len, pos: start + 1 });
    i = start + len;
    blocks.push({ id, data, offset: start, raw: s.slice(start, i) });
  }
  return { blocks, end: i };
}

/** Read the header and optional blocks of a key block (or of a header alone). */
export function parseTr31Header(input: string): Tr31Header {
  const s = clean(input);
  if (s.length < 16) throw err('tr31.short', `A key block starts with a 16-character header; got ${s.length} characters.`, { n: s.length });
  const lenField = s.slice(1, 5);
  if (!/^\d{4}$/.test(lenField)) throw err('tr31.lengthField', `Characters 2–5 are the key block length in 4 digits; got "${lenField}".`, { v: lenField });
  const countField = s.slice(12, 14);
  if (!/^\d{2}$/.test(countField)) throw err('tr31.blockCount', `Characters 13–14 are the number of optional blocks in 2 digits; got "${countField}".`, { v: countField });
  const { blocks, end } = parseBlocks(s, Number(countField));
  return {
    version: s[0]!,
    length: Number(lenField),
    usage: s.slice(5, 7),
    algorithm: s[7]!,
    mode: s[8]!,
    versionNumber: s.slice(9, 11),
    exportability: s[11]!,
    blockCount: Number(countField),
    reserved: s.slice(14, 16),
    blocks,
    text: s.slice(0, end),
  };
}

function kbpkBytes(version: Tr31Version, kbpkHex: string): number[] {
  const k = Array.from(hexToBytes(kbpkHex));
  if (!k.length) throw err('tr31.kbpkEmpty', 'Enter the KBPK.');
  const allowed = TR31_SPEC[version].kbpk;
  if (!allowed.includes(k.length)) {
    throw err('tr31.kbpkLength', `Version ${version} takes a KBPK of ${allowed.join(', ')} bytes; got ${k.length}.`, { v: version, lens: allowed.join(', '), got: k.length });
  }
  return k;
}

function asVersion(v: string): Tr31Version {
  if (!(TR31_VERSIONS as string[]).includes(v)) throw err('tr31.version', `Version ${v} cannot be unwrapped or built here; versions A, B, C and D can.`, { v });
  return v as Tr31Version;
}

/** The two keys a key block is protected with: the encryption key (KBEK) and the MAC key (KBAK). */
export function deriveTr31Keys(version: Tr31Version, kbpk: number[]): { kbek: number[]; kbak: number[] } {
  if (version === 'A' || version === 'C') {
    return { kbek: kbpk.map((b) => b ^ 0x45), kbak: kbpk.map((b) => b ^ 0x4d) };
  }
  // Key derivation input (TR-31:2018 §5.3.2): counter, usage (0000 encryption, 0001 MAC),
  // separator 00, algorithm, key length in bits.
  const aes = version === 'D';
  const alg = aes ? { 16: [0, 2, 0x00, 0x80], 24: [0, 3, 0x00, 0xc0], 32: [0, 4, 0x01, 0x00] }[kbpk.length]!
    : { 16: [0, 0, 0x00, 0x80], 24: [0, 1, 0x00, 0xc0] }[kbpk.length]!;
  const out = aes ? 16 : 8;
  const calls = Math.ceil(kbpk.length / out);
  const derive = (usage: number) => {
    const k: number[] = [];
    for (let i = 1; i <= calls; i++) k.push(...cmac(aes ? 'aes' : 'tdes', kbpk, [i, 0, usage, 0, ...alg]));
    return k.slice(0, kbpk.length);
  };
  return { kbek: derive(0), kbak: derive(1) };
}

const ascii = (s: string) => [...s].map((c) => c.charCodeAt(0));

function macOf(version: Tr31Version, kbak: number[], header: string, keyData: number[]): number[] {
  const data = [...ascii(header), ...keyData];
  if (version === 'A' || version === 'C') return cbcMac('des', kbak, data).slice(0, 4);
  return cmac(version === 'D' ? 'aes' : 'tdes', kbak, data);
}

/** Key check value(s) of a key, for the algorithm the header names (TDES: encrypt zeros; AES: CMAC of zeros, and the encrypt-01 convention). */
export function tr31Kcv(keyHex: string, algorithm: string): { legacy?: string; cmac?: string } {
  const n = normalizeHex(keyHex).length / 2;
  try {
    if (algorithm === 'A' && [16, 24, 32].includes(n)) return { cmac: aesCmacKcv(hexToBytes(keyHex)), legacy: calcKcv(keyHex, 'aes') };
    if ((algorithm === 'T' || algorithm === 'D') && [8, 16, 24].includes(n)) return { legacy: calcKcv(keyHex, 'des') };
  } catch { /* not a key of that algorithm */ }
  return {};
}

export interface Tr31Unwrapped {
  header: Tr31Header;
  version: Tr31Version;
  kbek: string;
  kbak: string;
  encrypted: string;
  mac: string;
  computedMac: string;
  macOk: boolean;
  /** present when the MAC verifies. */
  clearKeyData?: string;
  keyBits?: number;
  key?: string;
  padding?: string;
  kbpkKcv: { legacy?: string; cmac?: string };
}

/** Unwrap a key block: check its structure and MAC, and give the clear key only when the MAC verifies. */
export function unwrapTr31(blockInput: string, kbpkHex: string): Tr31Unwrapped {
  const s = clean(blockInput);
  const header = parseTr31Header(s);
  const version = asVersion(header.version);
  const spec = TR31_SPEC[version];
  if (header.length !== s.length) throw err('tr31.lengthMismatch', `The header says the key block is ${header.length} characters long; it is ${s.length}.`, { stated: header.length, got: s.length });
  if (s.length % spec.block) throw err('tr31.multiple', `A version ${version} key block is a multiple of ${spec.block} characters long; this one is ${s.length}.`, { v: version, bs: spec.block, n: s.length });
  const body = s.slice(header.text.length);
  const macHex = body.slice(-spec.mac * 2);
  const encHex = body.slice(0, -spec.mac * 2);
  if (!/^[0-9A-Fa-f]*$/.test(body)) throw err('tr31.bodyHex', 'After the header, the encrypted key data and the MAC are hex digits.');
  if (encHex.length < spec.block * 2 || encHex.length % (spec.block * 2)) throw err('tr31.encLength', `The encrypted key data is a whole number of ${spec.block}-byte blocks; got ${encHex.length / 2} bytes.`, { bs: spec.block, n: encHex.length / 2 });
  const kbpk = kbpkBytes(version, kbpkHex);
  const { kbek, kbak } = deriveTr31Keys(version, kbpk);
  const enc = Array.from(hexToBytes(encHex));
  const mac = Array.from(hexToBytes(macHex));
  const algo = version === 'D' ? 'aes' : 'des';
  let clear: number[];
  let computed: number[];
  if (version === 'A' || version === 'C') {
    computed = macOf(version, kbak, header.text, enc);
    clear = symCrypt('des', 'cbc', kbek, ascii(header.text.slice(0, 8)), enc, true);
  } else {
    clear = symCrypt(algo, 'cbc', kbek, mac, enc, true);
    computed = macOf(version, kbak, header.text, clear);
  }
  const out: Tr31Unwrapped = {
    header, version,
    kbek: bytesToHex(kbek), kbak: bytesToHex(kbak),
    encrypted: encHex.toUpperCase(), mac: macHex.toUpperCase(), computedMac: bytesToHex(computed),
    macOk: bytesToHex(computed) === macHex.toUpperCase(),
    kbpkKcv: version === 'D' ? { cmac: aesCmacKcv(kbpk) } : { legacy: calcKcv(bytesToHex(kbpk), 'des') },
  };
  if (!out.macOk) return out;
  const bits = (clear[0]! << 8) | clear[1]!;
  if (bits % 8 || 2 + bits / 8 > clear.length) {
    throw err('tr31.keyLength', `The decrypted key length field says ${bits} bits, which does not fit the ${clear.length - 2} bytes of key data.`, { bits, n: clear.length - 2 });
  }
  out.clearKeyData = bytesToHex(clear);
  out.keyBits = bits;
  out.key = bytesToHex(clear.slice(2, 2 + bits / 8));
  out.padding = bytesToHex(clear.slice(2 + bits / 8));
  return out;
}

export interface Tr31Fields {
  version: string;
  usage: string;
  algorithm: string;
  mode: string;
  versionNumber: string;
  exportability: string;
  /** characters 15–16 (reserved / key context), normally "00". */
  reserved?: string;
  blocks: { id: string; data: string }[];
}

/**
 * The header for these fields, with a PB padding block added when the optional blocks do not end
 * on a cipher block boundary, and "0000" as the length (wrapTr31 fills it in).
 */
export function buildTr31Header(f: Tr31Fields): string {
  const version = asVersion(f.version);
  const one = (v: string, name: string, code: string) => {
    if (!/^[0-9A-Z]$/.test(v)) throw err(code, `${name} is one character (A–Z or 0–9); got "${v}".`, { v });
  };
  if (!/^[0-9A-Z]{2}$/.test(f.usage)) throw err('tr31.usage', `Key usage is 2 characters (A–Z or 0–9); got "${f.usage}".`, { v: f.usage });
  one(f.algorithm, 'Algorithm', 'tr31.algorithm');
  one(f.mode, 'Mode of use', 'tr31.mode');
  one(f.exportability, 'Exportability', 'tr31.exportability');
  if (!/^[0-9A-Za-z]{2}$/.test(f.versionNumber)) throw err('tr31.versionNumber', `The key version number is 2 characters; got "${f.versionNumber}".`, { v: f.versionNumber });
  const reserved = f.reserved ?? '00';
  if (!/^[0-9A-Z]{2}$/.test(reserved)) throw err('tr31.reserved', `Characters 15–16 are 2 characters, normally 00; got "${reserved}".`, { v: reserved });
  let opt = '';
  for (const b of f.blocks) {
    if (!/^[0-9A-Za-z]{2}$/.test(b.id)) throw err('tr31.blockIdBuild', `An optional block ID is 2 letters or digits; got "${b.id}".`, { id: b.id });
    if (b.id === 'PB') throw err('tr31.pbBuild', 'Leave out the PB block: the padding block is added when it is needed.');
    if (!PRINTABLE.test(b.data)) throw err('tr31.blockData', `Optional block ${b.id}: the data must be printable ASCII.`, { id: b.id });
    const len = b.data.length + 4;
    if (len <= 255) opt += b.id + len.toString(16).toUpperCase().padStart(2, '0') + b.data;
    else if (b.data.length + 10 <= 0xffff) opt += `${b.id}0002${(b.data.length + 10).toString(16).toUpperCase().padStart(4, '0')}${b.data}`;
    else throw err('tr31.blockTooLong', `Optional block ${b.id} is too long.`, { id: b.id });
  }
  let count = f.blocks.length;
  const bs = TR31_SPEC[version].block;
  if (opt.length % bs) {
    const pad = (bs - ((opt.length + 4) % bs)) % bs;
    opt += 'PB' + (4 + pad).toString(16).toUpperCase().padStart(2, '0') + '0'.repeat(pad);
    count++;
  }
  if (count > 99) throw err('tr31.tooManyBlocks', 'A key block has at most 99 optional blocks.');
  return `${version}0000${f.usage}${f.algorithm}${f.mode}${f.versionNumber}${f.exportability}${String(count).padStart(2, '0')}${reserved}${opt}`;
}

export interface Tr31Wrapped {
  block: string;
  header: string;
  kbek: string;
  kbak: string;
  clearKeyData: string;
  padding: string;
  encrypted: string;
  mac: string;
}

/**
 * Wrap a key. `paddingHex` gives the padding bytes (to reproduce a key block); when it is empty,
 * random padding is used, as long as needed to reach a whole number of cipher blocks, or to hide
 * the key length when `maskTo` (bytes) is given.
 */
export function wrapTr31(opts: { fields: Tr31Fields; kbpkHex: string; keyHex: string; paddingHex?: string; maskTo?: number; random?: (n: number) => number[] }): Tr31Wrapped {
  const headerNoLen = buildTr31Header(opts.fields);
  const version = opts.fields.version as Tr31Version;
  const spec = TR31_SPEC[version];
  const kbpk = kbpkBytes(version, opts.kbpkHex);
  const key = Array.from(hexToBytes(opts.keyHex));
  if (!key.length) throw err('tr31.keyEmpty', 'Enter the key to wrap.');
  let padding: number[];
  if (normalizeHex(opts.paddingHex ?? '')) {
    padding = Array.from(hexToBytes(opts.paddingHex!));
    if ((2 + key.length + padding.length) % spec.block) {
      throw err('tr31.padding', `The 2-byte length, the key and the padding must add up to a multiple of ${spec.block} bytes; ${2 + key.length + padding.length} bytes do not.`, { bs: spec.block, n: 2 + key.length + padding.length });
    }
  } else {
    const target = Math.max(key.length, opts.maskTo ?? 0);
    let n = 2 + target;
    n += (spec.block - (n % spec.block)) % spec.block;
    const rnd = opts.random ?? ((len: number) => Array.from(crypto.getRandomValues(new Uint8Array(len))));
    padding = rnd(n - 2 - key.length);
  }
  const clear = [(key.length * 8) >> 8, (key.length * 8) & 0xff, ...key, ...padding];
  const total = headerNoLen.length + clear.length * 2 + spec.mac * 2;
  if (total > 9999) throw err('tr31.tooLong', 'The key block would be longer than 9999 characters.');
  const header = headerNoLen[0] + String(total).padStart(4, '0') + headerNoLen.slice(5);
  const { kbek, kbak } = deriveTr31Keys(version, kbpk);
  let enc: number[];
  let mac: number[];
  if (version === 'A' || version === 'C') {
    enc = symCrypt('des', 'cbc', kbek, ascii(header.slice(0, 8)), clear, false);
    mac = macOf(version, kbak, header, enc);
  } else {
    mac = macOf(version, kbak, header, clear);
    enc = symCrypt(version === 'D' ? 'aes' : 'des', 'cbc', kbek, mac, clear, false);
  }
  return {
    block: header + bytesToHex(enc) + bytesToHex(mac),
    header,
    kbek: bytesToHex(kbek),
    kbak: bytesToHex(kbak),
    clearKeyData: bytesToHex(clear),
    padding: bytesToHex(padding),
    encrypted: bytesToHex(enc),
    mac: bytesToHex(mac),
  };
}
