/**
 * Secured Response Packets, the Proof of Receipt (ETSI TS 102 225 §5.2), in their SMS form (3GPP TS 31.115 §4.4).
 * Ported from SimProbe.Ota/ResponsePacket.cs (IDNTEQ, MIT).
 */
import { AbsentCheck, CheckStatus, CommandPacket, verifyChecksum } from "./commandPacket.ts";
import type { CheckResult } from "./commandPacket.ts";
import { bytesEqual, checkByte, concatBytes, OtaError } from "./hex.ts";
import * as OtaCrypto from "./otaCrypto.ts";
import { ChecksumAlgorithm, Integrity, KeyIdentifiers, NoKeys, Spi } from "./security.ts";
import type { OtaKeys } from "./security.ts";

/** The parts of a command a PoR is read with: its SPI (PoR ciphering and RC/CC), KIc and KID. */
export interface PorContext {
  readonly spi: Spi;
  readonly kic: number;
  readonly kid: number;
}

export function porContext(spi: Spi, kic: number, kid: number): PorContext {
  return { spi, kic: checkByte(kic, "KIc"), kid: checkByte(kid, "KID") };
}

export function porContextOf(command: CommandPacket): PorContext {
  return porContext(command.spi, command.kic, command.kid);
}

const CLEAR_LENGTH = 6;
const MINIMUM_RHL = 10;
/** UDHL, IEIa '71' and IEIDLa: always part of the RC/CC (TS 31.115 §4.4, §4.5). */
const UDH = Uint8Array.of(0x02, 0x71, 0x00);

interface ResponsePacketFields {
  bytes: Uint8Array;
  hadUdh: boolean;
  statusWord: number | null;
  rpl: number;
  rhl: number;
  tar: Uint8Array;
  sentTail: Uint8Array;
  plainTail: Uint8Array | null;
  ciphered: boolean;
  check: CheckResult;
  notes: string[];
}

/**
 * A secured Response Packet, the Proof of Receipt (TS 102 225 §5.2), in its SMS form (TS 31.115 §4.4): the user
 * data header '02 71 00' (RPI), RPL on two octets, RHI a null field, RHL on one octet.
 * `[02 71 00] RPL(2) RHL TAR(3) | CNTR(5) PCNTR status RC/CC/DS additional-data padding`
 * Everything after the bar is ciphered when the command's SPI2 b5 asks for it.
 */
export class ResponsePacket {
  /** The packet from the RPL to the end (without the UDH or a status word). */
  readonly bytes: Uint8Array;
  readonly hadUdh: boolean;
  /** A status word found after the packet, as when an ENVELOPE response is pasted with its SW. */
  readonly statusWord: number | null;
  readonly rpl: number;
  readonly rhl: number;
  readonly tar: Uint8Array;
  readonly sentTail: Uint8Array;
  readonly plainTail: Uint8Array | null;
  readonly ciphered: boolean;
  readonly check: CheckResult;
  readonly notes: readonly string[];

  private constructor(f: ResponsePacketFields) {
    this.bytes = f.bytes;
    this.hadUdh = f.hadUdh;
    this.statusWord = f.statusWord;
    this.rpl = f.rpl;
    this.rhl = f.rhl;
    this.tar = f.tar;
    this.sentTail = f.sentTail;
    this.plainTail = f.plainTail;
    this.ciphered = f.ciphered;
    this.check = f.check;
    this.notes = f.notes;
  }

  get checksumLength(): number {
    return this.rhl - MINIMUM_RHL;
  }
  get counter(): Uint8Array | null {
    return this.plainTail?.slice(0, 5) ?? null;
  }
  get paddingCount(): number | null {
    return this.plainTail?.[5] ?? null;
  }
  get status(): number | null {
    return this.plainTail?.[6] ?? null;
  }
  get checksum(): Uint8Array | null {
    return this.plainTail?.slice(7, 7 + this.checksumLength) ?? null;
  }
  get additionalData(): Uint8Array | null {
    const t = this.plainTail;
    if (t === null) return null;
    const start = 7 + this.checksumLength;
    return t.slice(start, Math.max(start, t.length - t[5]!));
  }
  get padding(): Uint8Array | null {
    const t = this.plainTail;
    if (t === null) return null;
    return t.slice(Math.max(7 + this.checksumLength, t.length - t[5]!));
  }

  /** The SMS user data: the UDH '02 71 00' and the packet. */
  get userData(): Uint8Array {
    return concatBytes(UDH, this.bytes);
  }

  /**
   * Build the PoR a card would send for a command: same TAR and CNTR, the given status and additional data,
   * secured as the command's SPI2 asks.
   */
  static build(
    context: PorContext,
    tar: Uint8Array,
    counter: Uint8Array,
    status: number,
    additionalData: Uint8Array,
    keys: OtaKeys,
    ccLength = 8,
  ): ResponsePacket {
    checkByte(status, "The status");
    if (tar.length !== 3) throw new OtaError("The TAR is 3 bytes.");
    if (counter.length !== 5) throw new OtaError("The counter (CNTR) is 5 bytes.");
    const spi = context.spi;
    const algorithm = KeyIdentifiers.checksumOf(context.kid, spi.porIntegrity);
    let sigLength: number;
    switch (spi.porIntegrity) {
      case Integrity.None:
        sigLength = 0;
        break;
      case Integrity.RedundancyCheck:
        if (algorithm === ChecksumAlgorithm.Crc16) sigLength = 2;
        else if (algorithm === ChecksumAlgorithm.Crc32) sigLength = 4;
        else throw new OtaError(`The PoR asks for an RC, but the KID's algorithm is ${KeyIdentifiers.name(algorithm)}.`);
        break;
      case Integrity.CryptographicChecksum:
        // As in the C#, the AES CMAC length is taken as given here; CommandPacket.build insists on 4 or 8.
        if (algorithm === ChecksumAlgorithm.AesCmac) sigLength = ccLength;
        else if (
          algorithm === ChecksumAlgorithm.DesCbcMac ||
          algorithm === ChecksumAlgorithm.TripleDes2KeyMac ||
          algorithm === ChecksumAlgorithm.TripleDes3KeyMac
        )
          sigLength = 8;
        else throw new OtaError(`The PoR asks for a CC, but the KID's algorithm is ${KeyIdentifiers.name(algorithm)}.`);
        break;
      default:
        throw new OtaError("Digital signatures are reserved; choose RC or CC.");
    }
    const cipher = KeyIdentifiers.cipherOf(context.kic);
    let padCount = 0;
    if (spi.porCiphered) {
      if (!OtaCrypto.canCipher(cipher)) throw new OtaError(`The PoR is to be ciphered, but the KIc's algorithm is ${KeyIdentifiers.name(cipher)}.`);
      const block = OtaCrypto.blockSize(cipher);
      padCount = (block - ((7 + sigLength + additionalData.length) % block)) % block;
    }
    const rhl = MINIMUM_RHL + sigLength;
    const rpl = 1 + rhl + additionalData.length + padCount;
    const clear = concatBytes((rpl >> 8) & 0xff, rpl & 0xff, rhl & 0xff, tar);
    const head = concatBytes(counter, padCount, status);
    const body = concatBytes(additionalData, new Uint8Array(padCount));
    const sig = sigLength === 0 ? new Uint8Array(0) : OtaCrypto.checksum(algorithm, keys.kid, concatBytes(UDH, clear, head, body), sigLength);
    let tail = concatBytes(head, sig, body);
    if (spi.porCiphered) tail = OtaCrypto.encrypt(cipher, keys.kic, tail);
    return ResponsePacket.parse(concatBytes(UDH, clear, tail), context, keys);
  }

  /**
   * Read a PoR: the SMS user data ('02 71 00' first) or the packet from the RPL on, optionally followed by a
   * status word. Without the command's SPI it is read as not ciphered and the RC/CC kind comes from the RHL.
   */
  static parse(input: Uint8Array, context: PorContext | null = null, keys: OtaKeys = NoKeys): ResponsePacket {
    const notes: string[] = [];
    const hadUdh = input.length >= 3 && bytesEqual(input.subarray(0, 3), UDH);
    let bytes = hadUdh ? input.slice(3) : input.slice();
    if (bytes.length < CLEAR_LENGTH + 7)
      throw new OtaError(`A response packet has at least ${CLEAR_LENGTH + 7} bytes (RPL to the status code); this has ${bytes.length}.`);
    const rpl = (bytes[0]! << 8) | bytes[1]!;
    let sw: number | null = null;
    if (rpl === bytes.length - 4) {
      sw = (bytes[bytes.length - 2]! << 8) | bytes[bytes.length - 1]!;
      bytes = bytes.slice(0, bytes.length - 2);
    } else if (rpl !== bytes.length - 2) notes.push(`The RPL says ${rpl} octets follow it, but ${bytes.length - 2} do.`);
    const rhl = bytes[2]!;
    if (rhl < MINIMUM_RHL || 3 + rhl > bytes.length)
      throw new OtaError(`The RHL is ${rhl}; it must be at least ${MINIMUM_RHL} and fit in the packet.`);

    const tail = bytes.slice(CLEAR_LENGTH);
    let plain: Uint8Array | null = tail;
    const ciphered = context?.spi.porCiphered ?? false;
    if (context === null) notes.push("Read without the command's SPI, so as not ciphered. Give the command to read a ciphered PoR.");
    else if (ciphered) {
      plain = null;
      const cipher = KeyIdentifiers.cipherOf(context.kic);
      if (!OtaCrypto.canCipher(cipher)) notes.push(`The KIc's algorithm is ${KeyIdentifiers.name(cipher)}, so the PoR cannot be deciphered here.`);
      else if (keys.kic === null) notes.push("The PoR is ciphered. Give the KIc key to decipher it.");
      else {
        try {
          plain = OtaCrypto.decrypt(cipher, keys.kic, tail);
        } catch (ex) {
          if (!(ex instanceof OtaError)) throw ex;
          notes.push(`Could not decipher: ${ex.message}`);
        }
      }
    }

    const sigLength = rhl - MINIMUM_RHL;
    if (plain !== null && plain[5]! > plain.length - 7 - sigLength)
      notes.push(`PCNTR says ${plain[5]} padding octets, more than the data holds${ciphered ? "; the KIc key may be wrong" : ""}.`);
    if (plain !== null && plain[6] !== 0x00 && plain.length > 7 + sigLength + plain[5]!)
      notes.push('Additional response data should be empty when the status is not "PoR OK" (TS 102 225 table 3).');

    let check = AbsentCheck;
    const integrity: Integrity =
      context?.spi.porIntegrity ??
      (sigLength === 0 ? Integrity.None : sigLength === 2 ? Integrity.RedundancyCheck : Integrity.CryptographicChecksum);
    if (integrity === Integrity.None) {
      if (sigLength > 0) notes.push(`The command asked for no RC/CC in the PoR, but the RHL leaves ${sigLength} octets for one.`);
    } else {
      // Without the command only a 2-byte field is unambiguous (CRC-16); 4 bytes is CRC-32 or a short AES CMAC.
      const algorithm =
        context === null
          ? sigLength === 2
            ? ChecksumAlgorithm.Crc16
            : ChecksumAlgorithm.Implicit
          : KeyIdentifiers.checksumOf(context.kid, integrity);
      check =
        plain === null
          ? { status: CheckStatus.NotChecked, text: "Not checked: the PoR is still ciphered.", computed: null }
          : algorithm === ChecksumAlgorithm.Implicit
            ? { status: CheckStatus.NotChecked, text: "Not checked: give the command's KID to know the algorithm.", computed: null }
            : verifyChecksum(
                algorithm,
                keys.kid,
                concatBytes(UDH, bytes.slice(0, CLEAR_LENGTH), plain.slice(0, 7), plain.slice(7 + sigLength)),
                plain.slice(7, 7 + sigLength),
              );
    }

    return new ResponsePacket({
      bytes, hadUdh, statusWord: sw, rpl, rhl, tar: bytes.slice(3, 6),
      sentTail: tail, plainTail: plain, ciphered, check, notes,
    });
  }

  /** Response status codes: TS 102 225 table 5, with '0B' and '0C' from TS 31.115 §7. */
  static statusName(status: number): string {
    switch (status) {
      case 0x00:
        return "PoR OK";
      case 0x01:
        return "RC/CC/DS failed";
      case 0x02:
        return "CNTR low";
      case 0x03:
        return "CNTR high";
      case 0x04:
        return "CNTR blocked";
      case 0x05:
        return "Ciphering error";
      case 0x06:
        return "Unidentified security error";
      case 0x07:
        return "Insufficient memory to process incoming message";
      case 0x08:
        return "More time needed";
      case 0x09:
        return "TAR unknown";
      case 0x0a:
        return "Insufficient security level";
      case 0x0b:
        return "Actual response data to be sent using SMS-SUBMIT";
      case 0x0c:
        return "Actual response data to be sent using Send USSD";
      default:
        return status >= 0xc0 && status <= 0xfe ? "Proprietary" : "Reserved";
    }
  }
}
