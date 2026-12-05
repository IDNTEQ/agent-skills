/**
 * The security header fields of ETSI TS 102 225 §5.1.1 to §5.1.3: SPI, KIc and KID, and the keys.
 * Ported from SimProbe.Ota/Security.cs (IDNTEQ, MIT).
 */
import { checkByte, hexOf } from "./hex.ts";

/** What protects a packet's integrity: SPI1 b2b1 for the command, SPI2 b4b3 for the PoR (TS 102 225 §5.1.1). */
export const Integrity = {
  None: 0,
  /** RC: a CRC, no key (KID §5.1.3.2). */
  RedundancyCheck: 1,
  /** CC: a MAC with the KID key (§5.1.3.1). */
  CryptographicChecksum: 2,
  /** DS: reserved, no algorithm is defined. */
  DigitalSignature: 3,
} as const;
export type Integrity = (typeof Integrity)[keyof typeof Integrity];

/** SPI1 b5b4: how the receiving entity treats the counter (TS 102 225 §5.1.1, §5.1.4). */
export const CounterMode = {
  /** The CNTR field is present but ignored. */
  None: 0,
  /** For information only, no replay check. */
  NoReplayCheck: 1,
  /** Processed only if higher than the card's counter. */
  Higher: 2,
  /** Processed only if exactly one higher than the card's counter. */
  OneHigher: 3,
} as const;
export type CounterMode = (typeof CounterMode)[keyof typeof CounterMode];

/** SPI2 b2b1: whether the card sends a Proof of Receipt. */
export const PorMode = {
  None: 0,
  Always: 1,
  OnError: 2,
  Reserved: 3,
} as const;
export type PorMode = (typeof PorMode)[keyof typeof PorMode];

export interface SpiOptions {
  por?: PorMode;
  porIntegrity?: Integrity;
  porCiphered?: boolean;
  porViaSubmit?: boolean;
}

/** The two-byte Security Parameter Indicator (TS 102 225 §5.1.1, SPI2 b6 from TS 31.115 §4.2). */
export class Spi {
  readonly first: number;
  readonly second: number;

  constructor(first: number, second: number) {
    this.first = checkByte(first, "SPI1");
    this.second = checkByte(second, "SPI2");
  }

  get integrity(): Integrity {
    return (this.first & 0x03) as Integrity;
  }
  get ciphered(): boolean {
    return (this.first & 0x04) !== 0;
  }
  get counter(): CounterMode {
    return ((this.first >> 3) & 0x03) as CounterMode;
  }
  get por(): PorMode {
    return (this.second & 0x03) as PorMode;
  }
  get porIntegrity(): Integrity {
    return ((this.second >> 2) & 0x03) as Integrity;
  }
  get porCiphered(): boolean {
    return (this.second & 0x10) !== 0;
  }
  /** SMS only: the PoR goes in an SMS-SUBMIT rather than the SMS-DELIVER-REPORT. */
  get porViaSubmit(): boolean {
    return (this.second & 0x20) !== 0;
  }
  /** Bits the specs reserve (SPI1 b8..b6, SPI2 b8b7), which should be zero. */
  get hasReservedBits(): boolean {
    return (this.first & 0xe0) !== 0 || (this.second & 0xc0) !== 0;
  }

  static create(integrity: Integrity, ciphered: boolean, counter: CounterMode, options: SpiOptions = {}): Spi {
    const { por = PorMode.None, porIntegrity = Integrity.None, porCiphered = false, porViaSubmit = false } = options;
    return new Spi(
      integrity | (ciphered ? 0x04 : 0) | (counter << 3),
      por | (porIntegrity << 2) | (porCiphered ? 0x10 : 0) | (porViaSubmit ? 0x20 : 0),
    );
  }

  equals(other: Spi): boolean {
    return this.first === other.first && this.second === other.second;
  }

  toString(): string {
    return hexOf(this.first) + hexOf(this.second);
  }

  static describeIntegrity(i: Integrity): string {
    switch (i) {
      case Integrity.None:
        return "no RC, CC or DS";
      case Integrity.RedundancyCheck:
        return "redundancy check (RC)";
      case Integrity.CryptographicChecksum:
        return "cryptographic checksum (CC)";
      default:
        return "digital signature (DS, reserved)";
    }
  }

  static describeCounter(c: CounterMode): string {
    switch (c) {
      case CounterMode.None:
        return "no counter";
      case CounterMode.NoReplayCheck:
        return "counter for information, no replay check";
      case CounterMode.Higher:
        return "process only if the counter is higher than the card's";
      default:
        return "process only if the counter is exactly one higher than the card's";
    }
  }

  static describePor(p: PorMode): string {
    switch (p) {
      case PorMode.None:
        return "no PoR";
      case PorMode.Always:
        return "PoR always";
      case PorMode.OnError:
        return "PoR only on error";
      default:
        return "reserved";
    }
  }
}

/** The ciphering algorithm in KIc b4..b1 (TS 102 225 §5.1.2). */
export const CipherAlgorithm = {
  /** Known implicitly by both sides; the packet does not say. */
  Implicit: "Implicit",
  /** Single DES in CBC mode (deprecated since Release 8). */
  DesCbc: "DesCbc",
  /** Triple DES, outer CBC, two keys (deprecated since Release 18). */
  TripleDes2Key: "TripleDes2Key",
  /** Triple DES, outer CBC, three keys (deprecated since Release 18). */
  TripleDes3Key: "TripleDes3Key",
  /** Single DES in ECB mode: KIc b4b3 = 11 in releases before 8. */
  DesEcb: "DesEcb",
  /** AES in CBC mode, 128, 192 or 256-bit key. */
  AesCbc: "AesCbc",
  Proprietary: "Proprietary",
  Reserved: "Reserved",
} as const;
export type CipherAlgorithm = (typeof CipherAlgorithm)[keyof typeof CipherAlgorithm];

/** The RC or CC algorithm in KID b4..b1 (TS 102 225 §5.1.3). */
export const ChecksumAlgorithm = {
  Implicit: "Implicit",
  /** DES CBC MAC (deprecated since Release 8). */
  DesCbcMac: "DesCbcMac",
  /** Triple DES outer-CBC MAC with two keys (deprecated since Release 18). */
  TripleDes2KeyMac: "TripleDes2KeyMac",
  /** Triple DES outer-CBC MAC with three keys (deprecated since Release 18). */
  TripleDes3KeyMac: "TripleDes3KeyMac",
  /** AES CMAC (NIST SP 800-38B), truncated to 4 or 8 bytes. */
  AesCmac: "AesCmac",
  /** CRC-16, ISO/IEC 13239. */
  Crc16: "Crc16",
  /** CRC-32, ISO/IEC 13239. */
  Crc32: "Crc32",
  Proprietary: "Proprietary",
  Reserved: "Reserved",
} as const;
export type ChecksumAlgorithm = (typeof ChecksumAlgorithm)[keyof typeof ChecksumAlgorithm];

/** Coding of the KIc and KID bytes: algorithm in b4..b1, key version in b8..b5. */
export const KeyIdentifiers = {
  version(keyIdentifier: number): number {
    return keyIdentifier >> 4;
  },

  kic(algorithm: CipherAlgorithm, version: number): number {
    const coding: Record<CipherAlgorithm, number | undefined> = {
      Implicit: 0x00,
      DesCbc: 0x01,
      TripleDes2Key: 0x05,
      TripleDes3Key: 0x09,
      DesEcb: 0x0d,
      AesCbc: 0x02,
      Proprietary: 0x03,
      Reserved: undefined,
    };
    const a = coding[algorithm];
    if (a === undefined) throw new RangeError("A reserved algorithm has no coding.");
    return combine(version, a);
  },

  cipherOf(kic: number): CipherAlgorithm {
    switch (kic & 0x03) {
      case 0:
        return CipherAlgorithm.Implicit;
      case 1:
        switch ((kic >> 2) & 0x03) {
          case 0:
            return CipherAlgorithm.DesCbc;
          case 1:
            return CipherAlgorithm.TripleDes2Key;
          case 2:
            return CipherAlgorithm.TripleDes3Key;
          default:
            return CipherAlgorithm.DesEcb;
        }
      case 2:
        return (kic & 0x0c) === 0 ? CipherAlgorithm.AesCbc : CipherAlgorithm.Reserved;
      default:
        return CipherAlgorithm.Proprietary;
    }
  },

  kid(algorithm: ChecksumAlgorithm, version: number): number {
    const coding: Record<ChecksumAlgorithm, number | undefined> = {
      Implicit: 0x00,
      DesCbcMac: 0x01,
      TripleDes2KeyMac: 0x05,
      TripleDes3KeyMac: 0x09,
      AesCmac: 0x02,
      Crc16: 0x01,
      Crc32: 0x05,
      Proprietary: 0x03,
      Reserved: undefined,
    };
    const a = coding[algorithm];
    if (a === undefined) throw new RangeError("A reserved algorithm has no coding.");
    return combine(version, a);
  },

  /** The KID's algorithm. Its coding depends on whether the SPI asks for an RC or a CC. */
  checksumOf(kid: number, integrity: Integrity): ChecksumAlgorithm {
    if (integrity === Integrity.RedundancyCheck) {
      switch (kid & 0x03) {
        case 0:
          return ChecksumAlgorithm.Implicit;
        case 1:
          switch ((kid >> 2) & 0x03) {
            case 0:
              return ChecksumAlgorithm.Crc16;
            case 1:
              return ChecksumAlgorithm.Crc32;
            default:
              return ChecksumAlgorithm.Reserved;
          }
        case 2:
          return ChecksumAlgorithm.Reserved;
        default:
          return ChecksumAlgorithm.Proprietary;
      }
    }
    if (integrity === Integrity.CryptographicChecksum) {
      switch (kid & 0x03) {
        case 0:
          return ChecksumAlgorithm.Implicit;
        case 1:
          switch ((kid >> 2) & 0x03) {
            case 0:
              return ChecksumAlgorithm.DesCbcMac;
            case 1:
              return ChecksumAlgorithm.TripleDes2KeyMac;
            case 2:
              return ChecksumAlgorithm.TripleDes3KeyMac;
            default:
              return ChecksumAlgorithm.Reserved;
          }
        case 2:
          return (kid & 0x0c) === 0 ? ChecksumAlgorithm.AesCmac : ChecksumAlgorithm.Reserved;
        default:
          return ChecksumAlgorithm.Proprietary;
      }
    }
    return ChecksumAlgorithm.Reserved;
  },

  /** A cipher or checksum algorithm's name. The values both kinds share (implicit, proprietary, reserved) read the same. */
  name(a: CipherAlgorithm | ChecksumAlgorithm): string {
    switch (a) {
      case "Implicit":
        return "known implicitly";
      case "DesCbc":
        return "DES CBC (deprecated)";
      case "TripleDes2Key":
        return "3DES CBC, 2 keys (deprecated)";
      case "TripleDes3Key":
        return "3DES CBC, 3 keys (deprecated)";
      case "DesEcb":
        return "DES ECB (releases before 8)";
      case "AesCbc":
        return "AES CBC";
      case "DesCbcMac":
        return "DES CBC MAC (deprecated)";
      case "TripleDes2KeyMac":
        return "3DES CBC MAC, 2 keys (deprecated)";
      case "TripleDes3KeyMac":
        return "3DES CBC MAC, 3 keys (deprecated)";
      case "AesCmac":
        return "AES CMAC";
      case "Crc16":
        return "CRC-16";
      case "Crc32":
        return "CRC-32";
      case "Proprietary":
        return "proprietary";
      default:
        return "reserved";
    }
  },

  /** The key lengths an algorithm takes, in bytes. */
  keyLengths(a: CipherAlgorithm | ChecksumAlgorithm): number[] {
    switch (a) {
      case "DesCbc":
      case "DesEcb":
      case "DesCbcMac":
        return [8];
      case "TripleDes2Key":
      case "TripleDes2KeyMac":
        return [16];
      case "TripleDes3Key":
      case "TripleDes3KeyMac":
        return [24];
      case "AesCbc":
      case "AesCmac":
        return [16, 24, 32];
      default:
        return [];
    }
  },
};

function combine(version: number, algorithm: number): number {
  if (!Number.isInteger(version) || version < 0 || version > 15) throw new RangeError("The key version is 0 to 15.");
  return (version << 4) | algorithm;
}

/** The key material for KIc (ciphering) and KID (CC). Either may be missing; nothing is stored. */
export interface OtaKeys {
  readonly kic: Uint8Array | null;
  readonly kid: Uint8Array | null;
}

export const NoKeys: OtaKeys = Object.freeze({ kic: null, kid: null });

export function otaKeys(kic: Uint8Array | null, kid: Uint8Array | null): OtaKeys {
  return { kic, kid };
}
