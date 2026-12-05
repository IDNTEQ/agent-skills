/**
 * The ciphers, MACs and CRCs of TS 102 225. The block ciphers and AES CMAC are the site's shared, proven
 * implementations (../crypto/crypto.ts); the OTA rules on top of them (zero padding, zero ICV, CC truncation)
 * and the CRCs are here. Ported from SimProbe.Ota/OtaCrypto.cs (IDNTEQ, MIT).
 */
import { aesCmac as sharedAesCmac, cbcMac, symCrypt } from "../crypto/crypto.ts";
import { OtaError } from "./hex.ts";
import { ChecksumAlgorithm, CipherAlgorithm, KeyIdentifiers } from "./security.ts";

export function blockSize(a: CipherAlgorithm): number {
  return a === CipherAlgorithm.AesCbc ? 16 : 8;
}

export function canCipher(a: CipherAlgorithm): boolean {
  return KeyIdentifiers.keyLengths(a).length > 0;
}

export function canCheck(a: ChecksumAlgorithm): boolean {
  return a === ChecksumAlgorithm.Crc16 || a === ChecksumAlgorithm.Crc32 || KeyIdentifiers.keyLengths(a).length > 0;
}

// ---------------------------------------------------------------- ciphering (§5.1.2)

/** Cipher data that is already a multiple of the block size. The initial chaining value is zero (§5.1.2). */
export function encrypt(a: CipherAlgorithm, key: Uint8Array | null, data: Uint8Array): Uint8Array {
  return run(a, key, data, true);
}

export function decrypt(a: CipherAlgorithm, key: Uint8Array | null, data: Uint8Array): Uint8Array {
  return run(a, key, data, false);
}

function run(a: CipherAlgorithm, key: Uint8Array | null, data: Uint8Array, forward: boolean): Uint8Array {
  checkKey(KeyIdentifiers.keyLengths(a), key, "KIc", KeyIdentifiers.name(a));
  if (data.length % blockSize(a) !== 0)
    throw new OtaError(`The ciphered part is ${data.length} bytes, not a multiple of the ${blockSize(a)}-byte block.`);
  refuseWeakKey(a, key!);
  if (data.length === 0) return new Uint8Array(0);
  const mode = a === CipherAlgorithm.DesEcb ? "ecb" : "cbc";
  // A zero IV (null) and no padding: the data already fills whole blocks.
  return Uint8Array.from(symCrypt(a === CipherAlgorithm.AesCbc ? "aes" : "des", mode, key!, null, Array.from(data), !forward));
}

// Weak and semi-weak DES keys (FIPS 74), with the parity bits cleared.
const WEAK_DES_KEYS = [
  "0101010101010101", "FEFEFEFEFEFEFEFE", "1F1F1F1F0E0E0E0E", "E0E0E0E0F1F1F1F1",
  "01FE01FE01FE01FE", "FE01FE01FE01FE01", "1FE01FE00EF10EF1", "E01FE01FF10EF10E",
  "01E001E001F101F1", "E001E001F101F101", "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E",
  "011F011F010E010E", "1F011F010E010E01", "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1",
].map((hex) => Array.from({ length: 8 }, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16) & 0xfe));

function sameIgnoringParity(a: ArrayLike<number>, aStart: number, b: ArrayLike<number>, bStart: number): boolean {
  for (let i = 0; i < 8; i++) if ((a[aStart + i]! & 0xfe) !== (b[bStart + i]! & 0xfe)) return false;
  return true;
}

/**
 * The C# library refuses the keys .NET refuses: DES weak and semi-weak keys, and 3DES keys whose first two
 * parts (or, with three keys, last two parts) are equal, parity bits ignored. Kept so both give the same answer.
 */
function refuseWeakKey(a: CipherAlgorithm, key: Uint8Array): void {
  let weak = false;
  if (a === CipherAlgorithm.DesCbc || a === CipherAlgorithm.DesEcb) weak = WEAK_DES_KEYS.some((w) => sameIgnoringParity(key, 0, w, 0));
  else if (a === CipherAlgorithm.TripleDes2Key || a === CipherAlgorithm.TripleDes3Key)
    weak = sameIgnoringParity(key, 0, key, 8) || (key.length === 24 && sameIgnoringParity(key, 8, key, 16));
  if (weak) throw new OtaError("This key is a weak DES key, which SimProbe will not use. Choose another test key.");
}

// ---------------------------------------------------------------- RC and CC (§5.1.3)

/**
 * The RC or CC over `data`. DES MACs pad with zeros to the block (§5.1.3.1: padding octets '00', not part of the
 * secured data); AES CMAC needs no padding and is cut to `ccLength`.
 */
export function checksum(a: ChecksumAlgorithm, key: Uint8Array | null, data: Uint8Array, ccLength = 8): Uint8Array {
  switch (a) {
    case ChecksumAlgorithm.Crc16: {
      const c16 = crc16(data);
      return Uint8Array.of(c16 >> 8, c16 & 0xff);
    }
    case ChecksumAlgorithm.Crc32: {
      const c32 = crc32(data);
      return Uint8Array.of(c32 >>> 24, (c32 >>> 16) & 0xff, (c32 >>> 8) & 0xff, c32 & 0xff);
    }
    case ChecksumAlgorithm.AesCmac: {
      checkKey(KeyIdentifiers.keyLengths(a), key, "KID", KeyIdentifiers.name(a));
      if (!Number.isInteger(ccLength) || ccLength < 0 || ccLength > 16) throw new RangeError(`A CMAC cannot be cut to ${ccLength} bytes.`);
      return aesCmac(key!, data).slice(0, ccLength);
    }
    case ChecksumAlgorithm.DesCbcMac:
    case ChecksumAlgorithm.TripleDes2KeyMac:
    case ChecksumAlgorithm.TripleDes3KeyMac: {
      checkKey(KeyIdentifiers.keyLengths(a), key, "KID", KeyIdentifiers.name(a));
      const padded = new Uint8Array(Math.ceil(data.length / 8) * 8);
      padded.set(data);
      refuseWeakKey(a === ChecksumAlgorithm.DesCbcMac ? CipherAlgorithm.DesCbc : CipherAlgorithm.TripleDes2Key, key!);
      // ISO 9797-1 MAC algorithm 1 with a zero ICV: the last block of the CBC encryption.
      return Uint8Array.from(cbcMac("des", key!, Array.from(padded)));
    }
    default:
      throw new OtaError(`Cannot compute a checksum with an algorithm that is ${KeyIdentifiers.name(a)}.`);
  }
}

function checkKey(lengths: number[], key: Uint8Array | null, which: string, algorithm: string): void {
  if (key === null || key.length === 0) throw new OtaError(`No ${which} key given.`);
  if (!lengths.includes(key.length))
    throw new OtaError(`The ${which} key is ${key.length} bytes; ${algorithm} takes ${lengths.join(" or ")}.`);
}

/**
 * CRC-16 per §5.1.3.2: generator x^16 + x^12 + x^5 + 1, register starts at FFFF, LSB of the first byte is the
 * highest term (so the reflected form, 8408), result XORed with FFFF and sent high byte first.
 */
export function crc16(data: ArrayLike<number>): number {
  let crc = 0xffff;
  for (let i = 0; i < data.length; i++) {
    const b = data[i]!;
    for (let bit = 0; bit < 8; bit++) {
      const carry = crc & 1;
      crc >>= 1;
      if ((carry ^ ((b >> bit) & 1)) !== 0) crc ^= 0x8408;
    }
  }
  return ~crc & 0xffff;
}

/** CRC-32 per §5.1.3.2 and annex B: the reflected polynomial EDB88320, start FFFFFFFF, final inversion. */
export function crc32(data: ArrayLike<number>): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    const b = data[i]!;
    for (let bit = 0; bit < 8; bit++) {
      const carry = crc & 1;
      crc >>>= 1;
      if ((carry ^ ((b >> bit) & 1)) !== 0) crc = (crc ^ 0xedb88320) >>> 0;
    }
  }
  return ~crc >>> 0;
}

/** AES-CMAC (NIST SP 800-38B, RFC 4493): the full 16-byte tag. */
export function aesCmac(key: Uint8Array, message: Uint8Array): Uint8Array {
  return Uint8Array.from(sharedAesCmac(key, Array.from(message)));
}
