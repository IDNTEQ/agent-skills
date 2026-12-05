/**
 * Secured Command Packets (ETSI TS 102 225 §5.1) in their SMS form (3GPP TS 31.115 §4.2).
 * Ported from SimProbe.Ota/CommandPacket.cs (IDNTEQ, MIT).
 */
import { bytesEqual, checkByte, concatBytes, formatHex, OtaError } from "./hex.ts";
import * as OtaCrypto from "./otaCrypto.ts";
import { ChecksumAlgorithm, CipherAlgorithm, CounterMode, Integrity, KeyIdentifiers, NoKeys, PorMode, Spi } from "./security.ts";
import type { OtaKeys } from "./security.ts";

/** The header fields the composer needs besides the secured data and the keys. */
export interface CommandHeader {
  spi: Spi;
  kic: number;
  kid: number;
  /** Toolkit Application Reference, 3 bytes (TS 101 220 annex D). */
  tar: Uint8Array;
  /** CNTR, 5 bytes. */
  counter: Uint8Array;
  /** Length of an AES CMAC checksum: 8 or 4 (TS 102 225 §5.1.3.1). DES MACs are always 8. Default 8. */
  ccLength?: number;
}

export const CheckStatus = {
  /** The SPI asks for no RC, CC or DS. */
  Absent: "Absent",
  Verified: "Verified",
  Failed: "Failed",
  /** Not checked: no key, the data is still ciphered, or the algorithm is not one we can compute. */
  NotChecked: "NotChecked",
} as const;
export type CheckStatus = (typeof CheckStatus)[keyof typeof CheckStatus];

/** The outcome of checking an RC or CC, with the value we computed when there is one. */
export interface CheckResult {
  readonly status: CheckStatus;
  readonly text: string;
  readonly computed: Uint8Array | null;
}

export const AbsentCheck: CheckResult = Object.freeze({ status: CheckStatus.Absent, text: "No RC, CC or DS.", computed: null });

function result(status: CheckStatus, text: string, computed: Uint8Array | null = null): CheckResult {
  return { status, text, computed };
}

/** Octets before the CNTR: CPL, CHL, SPI, KIc, KID, TAR. */
const CLEAR_LENGTH = 10;
/** CHL for no RC/CC/DS: SPI 2, KIc, KID, TAR 3, CNTR 5, PCNTR. */
const MINIMUM_CHL = 13;

interface CommandPacketFields {
  bytes: Uint8Array;
  cpl: number;
  chl: number;
  spi: Spi;
  kic: number;
  kid: number;
  tar: Uint8Array;
  sentTail: Uint8Array;
  plainTail: Uint8Array | null;
  check: CheckResult;
  notes: string[];
}

/**
 * A secured Command Packet (TS 102 225 §5.1) in its SMS form (TS 31.115 §4.2): CPL on two octets, CHI a null
 * field, CHL on one octet. The CPI is the UDH element '70' and travels outside these bytes.
 * `CPL(2) CHL(1) SPI(2) KIc KID TAR(3) | CNTR(5) PCNTR RC/CC/DS secured-data padding`
 * Everything after the bar is ciphered when SPI1 b3 is set.
 */
export class CommandPacket {
  /** The packet as sent, from the CPL to the end. */
  readonly bytes: Uint8Array;
  readonly cpl: number;
  readonly chl: number;
  readonly spi: Spi;
  readonly kic: number;
  readonly kid: number;
  readonly tar: Uint8Array;
  /** The bytes from the CNTR on, as sent (ciphered or not). */
  readonly sentTail: Uint8Array;
  /** The same bytes in the clear, or null when they are ciphered and could not be deciphered. */
  readonly plainTail: Uint8Array | null;
  readonly check: CheckResult;
  /** Things the specs do not allow or advise against, and why a part could not be read. */
  readonly notes: readonly string[];

  private constructor(f: CommandPacketFields) {
    this.bytes = f.bytes;
    this.cpl = f.cpl;
    this.chl = f.chl;
    this.spi = f.spi;
    this.kic = f.kic;
    this.kid = f.kid;
    this.tar = f.tar;
    this.sentTail = f.sentTail;
    this.plainTail = f.plainTail;
    this.check = f.check;
    this.notes = f.notes;
  }

  get cipher(): CipherAlgorithm {
    return KeyIdentifiers.cipherOf(this.kic);
  }
  get checksumAlgorithm(): ChecksumAlgorithm {
    return KeyIdentifiers.checksumOf(this.kid, this.spi.integrity);
  }
  /** Length of the RC/CC/DS, from the CHL. */
  get checksumLength(): number {
    return this.chl - MINIMUM_CHL;
  }
  get deciphered(): boolean {
    return this.spi.ciphered && this.plainTail !== null;
  }

  get counter(): Uint8Array | null {
    return this.plainTail?.slice(0, 5) ?? null;
  }
  get paddingCount(): number | null {
    return this.plainTail?.[5] ?? null;
  }
  get checksum(): Uint8Array | null {
    return this.plainTail?.slice(6, 6 + this.checksumLength) ?? null;
  }
  /** The secured data without the padding. */
  get securedData(): Uint8Array | null {
    const t = this.plainTail;
    if (t === null) return null;
    const start = 6 + this.checksumLength;
    return t.slice(start, Math.max(start, t.length - t[5]!));
  }
  get padding(): Uint8Array | null {
    const t = this.plainTail;
    if (t === null) return null;
    return t.slice(Math.max(6 + this.checksumLength, t.length - t[5]!));
  }

  /**
   * Compose a packet. RC/CC first, over CPL, CHL, SPI, KIc, KID, TAR, CNTR, PCNTR, the secured data and its
   * padding (TS 31.115 §4.2: CPL and CHL are included to reach 16 octets before the checksum); then cipher from
   * the CNTR on (TS 102 225 §5.1, table 2 notes 1 and 2). Ciphering pads the secured data with zeros so the
   * ciphered part fills whole blocks, and PCNTR says how many.
   */
  static build(header: CommandHeader, securedData: Uint8Array, keys: OtaKeys): CommandPacket {
    const kic = checkByte(header.kic, "KIc");
    const kid = checkByte(header.kid, "KID");
    if (header.tar.length !== 3) throw new OtaError("The TAR is 3 bytes.");
    if (header.counter.length !== 5) throw new OtaError("The counter (CNTR) is 5 bytes.");
    const spi = header.spi;
    const checksumAlgorithm = KeyIdentifiers.checksumOf(kid, spi.integrity);
    const sigLength = signatureLength(spi.integrity, checksumAlgorithm, header.ccLength ?? 8);

    let padCount = 0;
    if (spi.ciphered) {
      const cipher = KeyIdentifiers.cipherOf(kic);
      if (!OtaCrypto.canCipher(cipher))
        throw new OtaError(`Ciphering is on, but the KIc's algorithm is ${KeyIdentifiers.name(cipher)}: choose DES, 3DES or AES.`);
      const block = OtaCrypto.blockSize(cipher);
      padCount = (block - ((6 + sigLength + securedData.length) % block)) % block;
    }

    const chl = MINIMUM_CHL + sigLength;
    const cpl = 1 + chl + securedData.length + padCount;
    if (cpl > 0xffff) throw new OtaError("The packet is too long: the CPL has two octets.");

    const clear = concatBytes(cpl >> 8, cpl & 0xff, chl, spi.first, spi.second, kic, kid, header.tar);
    const body = concatBytes(securedData, new Uint8Array(padCount));
    const counter = concatBytes(header.counter, padCount);
    const sig =
      sigLength === 0 ? new Uint8Array(0) : OtaCrypto.checksum(checksumAlgorithm, keys.kid, concatBytes(clear, counter, body), sigLength);
    let tail = concatBytes(counter, sig, body);
    if (spi.ciphered) tail = OtaCrypto.encrypt(KeyIdentifiers.cipherOf(kic), keys.kic, tail);
    return CommandPacket.parse(concatBytes(clear, tail), keys);
  }

  /**
   * Read a packet (CPL to the end). With the KIc key it deciphers; with the KID key (or none, for an RC) it
   * checks the RC/CC. Throws OtaError only when the header itself cannot be read.
   */
  static parse(bytes: Uint8Array, keys: OtaKeys = NoKeys): CommandPacket {
    if (bytes.length < CLEAR_LENGTH + 6)
      throw new OtaError(`A command packet has at least ${CLEAR_LENGTH + 6} bytes (CPL to PCNTR); this has ${bytes.length}.`);
    const notes: string[] = [];
    const cpl = (bytes[0]! << 8) | bytes[1]!;
    const chl = bytes[2]!;
    const spi = new Spi(bytes[3]!, bytes[4]!);
    if (cpl !== bytes.length - 2) notes.push(`The CPL says ${cpl} octets follow it, but ${bytes.length - 2} do.`);
    if (chl < MINIMUM_CHL || 3 + chl > bytes.length)
      throw new OtaError(`The CHL is ${chl}; it must be at least ${MINIMUM_CHL} and fit in the packet.`);
    notes.push(...CommandPacket.headerNotes(spi, bytes[5]!, bytes[6]!));

    const tail = bytes.slice(CLEAR_LENGTH);
    let plain: Uint8Array | null = tail;
    const cipher = KeyIdentifiers.cipherOf(bytes[5]!);
    if (spi.ciphered) {
      plain = null;
      if (!OtaCrypto.canCipher(cipher)) notes.push(`The KIc's algorithm is ${KeyIdentifiers.name(cipher)}, so the packet cannot be deciphered here.`);
      else if (keys.kic === null) notes.push("The packet is ciphered. Give the KIc key to decipher it.");
      else {
        try {
          plain = OtaCrypto.decrypt(cipher, keys.kic, tail);
        } catch (ex) {
          if (!(ex instanceof OtaError)) throw ex;
          notes.push(`Could not decipher: ${ex.message}`);
        }
      }
    }

    const sigLength = chl - MINIMUM_CHL;
    if (plain !== null && plain[5]! > plain.length - 6 - sigLength) {
      notes.push(`PCNTR says ${plain[5]} padding octets, more than the secured data holds${spi.ciphered ? "; the KIc key may be wrong" : ""}.`);
    }

    let check = AbsentCheck;
    if (spi.integrity !== Integrity.None) {
      const algorithm = KeyIdentifiers.checksumOf(bytes[6]!, spi.integrity);
      check =
        plain === null
          ? result(CheckStatus.NotChecked, "Not checked: the packet is still ciphered.")
          : verifyChecksum(
              algorithm,
              keys.kid,
              concatBytes(bytes.slice(0, CLEAR_LENGTH), plain.slice(0, 6), plain.slice(6 + sigLength)),
              plain.slice(6, 6 + sigLength),
            );
    }

    return new CommandPacket({
      bytes, cpl, chl, spi, kic: bytes[5]!, kid: bytes[6]!, tar: bytes.slice(7, 10),
      sentTail: tail, plainTail: plain, check, notes,
    });
  }

  /** What TS 102 225 §5.1.1, §5.1.2, §5.1.3 and annex A.2 forbid or reserve in an SPI/KIc/KID combination. */
  static headerNotes(spi: Spi, kic: number, kid: number): string[] {
    const notes: string[] = [];
    if (spi.hasReservedBits) notes.push("Reserved SPI bits are set; they should be zero (TS 102 225 §5.1.1).");
    if (spi.integrity === Integrity.DigitalSignature) notes.push("DS is reserved: TS 102 225 defines no signature algorithm.");
    if (spi.por === PorMode.Reserved) notes.push("SPI2 b2b1 = 11 is reserved.");
    const aes =
      (spi.ciphered && KeyIdentifiers.cipherOf(kic) === CipherAlgorithm.AesCbc) ||
      (spi.integrity === Integrity.CryptographicChecksum && KeyIdentifiers.checksumOf(kid, spi.integrity) === ChecksumAlgorithm.AesCmac);
    if (aes && (spi.counter === CounterMode.None || spi.counter === CounterMode.NoReplayCheck))
      notes.push("AES must be used with counter mode 10 or 11 (replay checked), per TS 102 225 §5.1.2 and §5.1.3.1.");
    if (spi.porIntegrity !== Integrity.None && spi.porIntegrity !== spi.integrity)
      notes.push(
        "The PoR's RC/CC must be the same kind as the command's (TS 102 225 §5.1.1, rule 1); a card answers \"unidentified security error\".",
      );
    if (spi.porCiphered && !(spi.ciphered && spi.integrity === Integrity.CryptographicChecksum))
      notes.push("A ciphered PoR needs a command that is ciphered and authenticated with a CC (TS 102 225 §5.1.1, rule 2).");
    if (spi.ciphered && KeyIdentifiers.cipherOf(kic) === CipherAlgorithm.Reserved) notes.push("The KIc's algorithm coding is reserved.");
    if (spi.integrity !== Integrity.None && KeyIdentifiers.checksumOf(kid, spi.integrity) === ChecksumAlgorithm.Reserved)
      notes.push("The KID's algorithm coding is reserved.");
    const kicVersion = KeyIdentifiers.version(kic);
    const kidVersion = KeyIdentifiers.version(kid);
    if (spi.ciphered && spi.integrity === Integrity.CryptographicChecksum && kicVersion !== 0 && kidVersion !== 0 && kicVersion !== kidVersion)
      notes.push(
        `KIc uses key version ${kicVersion} and KID version ${kidVersion}; GlobalPlatform cards reject different versions (TS 102 225 annex A.2).`,
      );
    return notes;
  }
}

function signatureLength(integrity: Integrity, algorithm: ChecksumAlgorithm, ccLength: number): number {
  switch (integrity) {
    case Integrity.None:
      return 0;
    case Integrity.RedundancyCheck:
      if (algorithm === ChecksumAlgorithm.Crc16) return 2;
      if (algorithm === ChecksumAlgorithm.Crc32) return 4;
      throw new OtaError(
        `The SPI asks for a redundancy check, but the KID's algorithm is ${KeyIdentifiers.name(algorithm)}: choose CRC-16 or CRC-32.`,
      );
    case Integrity.CryptographicChecksum:
      if (algorithm === ChecksumAlgorithm.AesCmac) {
        if (ccLength === 4 || ccLength === 8) return ccLength;
        throw new OtaError("An AES CMAC checksum is 4 or 8 bytes.");
      }
      if (
        algorithm === ChecksumAlgorithm.DesCbcMac ||
        algorithm === ChecksumAlgorithm.TripleDes2KeyMac ||
        algorithm === ChecksumAlgorithm.TripleDes3KeyMac
      )
        return 8;
      throw new OtaError(
        `The SPI asks for a cryptographic checksum, but the KID's algorithm is ${KeyIdentifiers.name(algorithm)}: choose DES, 3DES or AES CMAC.`,
      );
    default:
      throw new OtaError("Digital signatures are reserved in TS 102 225 and have no algorithm; choose RC or CC.");
  }
}

/** Compare a received RC/CC with the one computed over `covered`. Shared with the PoR. */
export function verifyChecksum(algorithm: ChecksumAlgorithm, kidKey: Uint8Array | null, covered: Uint8Array, received: Uint8Array): CheckResult {
  const name = algorithm === ChecksumAlgorithm.Crc16 || algorithm === ChecksumAlgorithm.Crc32 ? "RC" : "CC";
  if (!OtaCrypto.canCheck(algorithm)) return result(CheckStatus.NotChecked, `Not checked: the KID's algorithm is ${KeyIdentifiers.name(algorithm)}.`);
  if (name === "CC" && kidKey === null) return result(CheckStatus.NotChecked, "Not checked: give the KID key to check the CC.");
  const fits =
    algorithm === ChecksumAlgorithm.Crc16
      ? received.length === 2
      : algorithm === ChecksumAlgorithm.Crc32
        ? received.length === 4
        : algorithm === ChecksumAlgorithm.AesCmac
          ? received.length === 4 || received.length === 8
          : received.length === 8;
  if (!fits)
    return result(CheckStatus.NotChecked, `Not checked: a ${received.length}-byte ${name} does not fit ${KeyIdentifiers.name(algorithm)}.`);
  let expected: Uint8Array;
  try {
    expected = OtaCrypto.checksum(algorithm, kidKey, covered, received.length);
  } catch (ex) {
    if (!(ex instanceof OtaError)) throw ex;
    return result(CheckStatus.NotChecked, `Not checked: ${ex.message}`);
  }
  return bytesEqual(expected, received)
    ? result(CheckStatus.Verified, `${name} matches (${KeyIdentifiers.name(algorithm)}).`, expected)
    : result(CheckStatus.Failed, `${name} does not match: computed ${formatHex(expected)}.`, expected);
}
