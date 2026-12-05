/**
 * IMSI parser: ITU-T E.212 and 3GPP TS 23.003 §2.2.
 *
 * Decodes MCC / MNC / MSIN from an IMSI string, shows both the 2- and 3-digit
 * MNC splits, and decodes and encodes raw EF_IMSI bytes (length byte + parity
 * nibble + swapped-nibble BCD, 3GPP TS 31.102 §4.2.2).
 */

import {
  hasMixedMncLength,
  lookupOperator,
  usesThreeDigitMnc,
  type NumberingData,
} from "./numbering.js";
import { hexToBytes, byteToBits, normalizeHex, digitsToBcdSwap } from "./hex.js";

export interface MncInterpretation {
  mncLength: 2 | 3;
  mnc: string;
  msin: string;
  operator?: string;
  /** The split this tool considers more likely. Both may be false. */
  preferred: boolean;
}

export interface ImsiResult {
  imsi: string;
  mcc: string;
  country?: string;
  iso?: string;
  /**
   * Both MNC/MSIN splits. `preferred` marks the likelier one; when the MCC has
   * mixed MNC lengths and neither MNC is recognised, neither is preferred.
   */
  interpretations: MncInterpretation[];
  warnings: string[];
  notes: string[];
}

export interface ImsiOptions {
  /** Country and operator data, which also decides the likely MNC length (see `NumberingData`). */
  data?: NumberingData;
  /**
   * The MNC length when it is known, e.g. from byte 4 of EF_AD on the card
   * (3GPP TS 31.102 §4.2.18). That split is then the preferred one.
   */
  mncLength?: 2 | 3;
}

/**
 * Parse a printed IMSI. Whitespace and `-` / `.` separators are ignored; any
 * other non-digit character is rejected with an error.
 */
export function parseImsi(raw: string, opts: ImsiOptions = {}): ImsiResult {
  const { data, mncLength } = opts;
  const warnings: string[] = [];
  const notes: string[] = [];
  const imsi = raw.replace(/[\s.-]/g, "");

  if (imsi.length === 0) throw new Error("No digits found in input.");
  if (!/^\d+$/.test(imsi)) {
    throw new Error("An IMSI contains decimal digits only; the input has other characters.");
  }
  if (imsi.length > 15) {
    warnings.push(`IMSI is ${imsi.length} digits; the maximum is 15.`);
  }
  if (imsi.length < 6) {
    warnings.push("IMSI is too short to contain a valid MCC + MNC.");
  }

  const mcc = imsi.slice(0, 3);
  const mccInfo = data?.lookupMcc(mcc);
  const asOf = data?.asOf ? ` (as of ${data.asOf})` : "";
  if (data && !mccInfo) {
    warnings.push(`MCC "${mcc}" is not assigned in the E.212 data${asOf}.`);
  }

  const rest = imsi.slice(3);
  const build = (len: 2 | 3): MncInterpretation => {
    const mnc = rest.slice(0, len);
    return {
      mncLength: len,
      mnc,
      msin: rest.slice(len),
      operator: lookupOperator(mcc, mnc, data),
      preferred: false,
    };
  };
  const two = build(2);
  const three = build(3);

  let interpretations: MncInterpretation[];
  if (mncLength === 2 || mncLength === 3) {
    const known = mncLength === 3 ? three : two;
    known.preferred = true;
    interpretations = mncLength === 3 ? [three, two] : [two, three];
    notes.push(`MNC length given as ${mncLength}.`);
  } else if (!data) {
    interpretations = [two, three];
    notes.push(
      "No numbering data given, so no split is marked likely. EF_AD byte 4 on the card gives the MNC length; pass it as { mncLength }."
    );
  } else if (hasMixedMncLength(mcc, data)) {
    // No MCC-wide rule: only an operator-table hit can favour one split. When both the 2-digit
    // and the 3-digit MNC are assigned (India: ITU's 2-digit 405-84 and the 3-digit 405-840), the
    // 3-digit one is the more specific match and wins.
    if (three.operator) three.preferred = true;
    else if (two.operator) two.preferred = true;
    interpretations = three.preferred ? [three, two] : [two, three];
    notes.push(
      three.operator && two.operator
        ? `MCC ${mcc} has both 2-digit and 3-digit MNCs, and both ${mcc}-${two.mnc} and ${mcc}-${three.mnc} are assigned; the more specific 3-digit split is marked likely.`
        : three.preferred || two.preferred
          ? `MCC ${mcc} has both 2-digit and 3-digit MNCs; the split whose MNC is assigned is marked likely.`
          : `MCC ${mcc} has both 2-digit and 3-digit MNCs and neither MNC is assigned, so no split is marked likely.`
    );
  } else if (usesThreeDigitMnc(mcc, data)) {
    three.preferred = true;
    interpretations = [three, two];
    notes.push(
      `Every MNC under MCC ${mcc} has 3 digits, so the 3-digit split is marked likely.`
    );
  } else if (!two.operator && three.operator) {
    three.preferred = true;
    interpretations = [two, three];
    notes.push(
      "Only the 3-digit MNC is assigned, so the 3-digit split is marked likely."
    );
  } else {
    two.preferred = true;
    interpretations = [two, three];
    notes.push(
      `MNCs under MCC ${mcc} have 2 digits in the E.212 data, so the 2-digit split is marked likely.`
    );
  }

  const likely = interpretations.find((i) => i.preferred && i.operator);
  const supplement = likely && data?.lookupMncSource?.(mcc, likely.mnc);
  if (likely && supplement) {
    const itu = data?.lookupMnc(mcc, likely.mnc)?.itu;
    notes.push(
      itu
        ? `The ITU E.212 list still has ${mcc}-${likely.mnc} as ${itu}; the operator comes from a newer allocation by ${supplement.name} (${supplement.url}).`
        : `${mcc}-${likely.mnc} is not in the ITU E.212 list; the operator comes from ${supplement.name} (${supplement.url}).`
    );
  }

  if (interpretations.some((i) => i.operator)) {
    notes.push(
      `Operator names are the E.212 assignees${asOf} and can lag behind rebrands; most MVNOs use the host network's MNC.`
    );
  }

  return {
    imsi,
    mcc,
    country: mccInfo?.country,
    iso: mccInfo?.iso,
    interpretations,
    warnings,
    notes,
  };
}

export interface EfImsiDecode {
  lengthByte: number;
  /** First nibble of the identity: parity bit (b4) + type of identity (b3..b1). */
  parityNibble: string;
  parity: "odd" | "even";
  imsi: string;
  bitBreakdown: string[];
  warnings: string[];
}

/**
 * Decode raw EF_IMSI (6F07) content: a length byte, then the IMSI as
 * swapped-nibble BCD whose very first nibble carries the parity bit and the
 * type of identity (3GPP TS 31.102 §4.2.2; coding per TS 24.008 mobile
 * identity: bits 3..1 = 001 for IMSI, bit 4 = 1 for an odd number of digits).
 *
 * Malformed content (bad length byte, truncated data, wrong identity type,
 * non-decimal digits) is rejected with an error.
 */
export function decodeEfImsi(rawHex: string): EfImsiDecode {
  const bytes = hexToBytes(rawHex);
  if (bytes.length < 2) {
    throw new Error("EF_IMSI needs at least a length byte plus one data byte.");
  }
  const lengthByte = bytes[0];
  if (lengthByte < 1 || lengthByte > 8) {
    throw new Error(
      `EF_IMSI length byte is 0x${lengthByte.toString(16).toUpperCase().padStart(2, "0")}; it must be 1–8.`
    );
  }
  if (bytes.length - 1 < lengthByte) {
    throw new Error(
      `EF_IMSI is truncated: the length byte says ${lengthByte} byte(s) of IMSI, but only ${bytes.length - 1} follow.`
    );
  }
  const dataBytes = bytes.slice(1, 1 + lengthByte);
  const warnings: string[] = [];

  // Build the swapped-nibble digit stream: for each byte, low nibble then high.
  let nibbles = "";
  const bitBreakdown: string[] = [];
  dataBytes.forEach((b, i) => {
    const low = (b & 0x0f).toString(16).toUpperCase();
    const high = ((b >> 4) & 0x0f).toString(16).toUpperCase();
    nibbles += low + high;
    bitBreakdown.push(
      `byte ${i + 1}: 0x${b.toString(16).toUpperCase().padStart(2, "0")} = ${byteToBits(
        b
      )} → low nibble ${low}, high nibble ${high}`
    );
  });

  // First nibble: b4 = parity (1 = odd number of digits), b3..b1 = type of
  // identity, which is 001 for an IMSI.
  const parityNibble = nibbles[0];
  const parityVal = parseInt(parityNibble, 16);
  if ((parityVal & 0x7) !== 0x1) {
    throw new Error(
      `First nibble is ${parityNibble}, not 9 or 1 (type of identity IMSI, TS 24.008): not EF_IMSI content.`
    );
  }
  const parity: "odd" | "even" = parityVal & 0x8 ? "odd" : "even";

  const imsi = nibbles.slice(1).replace(/F+$/g, "");
  if (!/^\d+$/.test(imsi)) {
    throw new Error(
      "EF_IMSI digits must be decimal, with F used only as trailing filler."
    );
  }
  if ((imsi.length % 2 === 1) !== (parity === "odd")) {
    warnings.push(
      `Parity bit says ${parity}, but ${imsi.length} digit(s) were decoded.`
    );
  }
  const trailing = bytes.slice(1 + lengthByte);
  if (trailing.some((b) => b !== 0xff)) {
    warnings.push(
      "Bytes after the declared IMSI length are not FF padding; they were ignored."
    );
  }

  return {
    lengthByte,
    parityNibble,
    parity,
    imsi,
    bitBreakdown,
    warnings,
  };
}

/** EF_IMSI is a 9-byte transparent file (3GPP TS 31.102 §4.2.2). */
export const EF_IMSI_BYTES = 9;

/**
 * Encode an IMSI as EF_IMSI file content (3GPP TS 31.102 §4.2.2, coding per
 * TS 24.008 §10.5.1.4): a length byte, then the parity/identity nibble (9 for an
 * odd number of digits, 1 for even) and the digits as swapped-nibble BCD, F
 * filler, and FF padding to the 9-byte file. The inverse of `decodeEfImsi`.
 */
export function encodeEfImsi(imsi: string): string {
  const d = imsi.replace(/[\s.-]/g, "");
  if (!/^\d{1,15}$/.test(d)) {
    throw new Error("An IMSI has 1 to 15 decimal digits.");
  }
  const body = digitsToBcdSwap((d.length % 2 === 1 ? "9" : "1") + d);
  const length = body.length / 2;
  return (length.toString(16).padStart(2, "0") + body).toUpperCase().padEnd(EF_IMSI_BYTES * 2, "F");
}

/**
 * True for a printed IMSI of 6 to 15 decimal digits (3 MCC + 2 or 3 MNC + MSIN,
 * 3GPP TS 23.003 §2.2). Spaces are ignored. It does not check that the MCC is
 * assigned: pass the result of `parseImsi` with data for that.
 */
export function isValidImsi(imsi: string): boolean {
  return /^\d{6,15}$/.test(imsi.replace(/\s/g, ""));
}

export type ImsiInput =
  | { kind: "plain"; imsi: ImsiResult }
  | { kind: "raw"; ef: EfImsiDecode; imsi: ImsiResult };

/**
 * True when the text has the structure of raw EF_IMSI content rather than a
 * printed IMSI. Spacing plays no part in the decision.
 *
 * - Any A–F nibble → raw (a printed IMSI is decimal).
 * - Otherwise raw only if it is whole bytes, the first byte is a length 1–8
 *   that the remaining bytes satisfy, and the identity nibble is 1 or 9. A
 *   printed IMSI cannot look like that: it would need an MCC of 01x–08x, and
 *   15 printed digits are an odd number of nibbles.
 */
export function looksLikeRawEfImsi(input: string): boolean {
  const h = normalizeHex(input);
  if (!/^[0-9A-F]+$/.test(h)) return false;
  if (/[A-F]/.test(h)) return true;
  if (h.length % 2 !== 0 || h.length < 4) return false;
  const lengthByte = parseInt(h.slice(0, 2), 16);
  if (lengthByte < 1 || lengthByte > 8) return false;
  if (h.length / 2 - 1 < lengthByte) return false;
  return h[3] === "1" || h[3] === "9";
}

/** Route tool input to the printed-IMSI parser or the EF_IMSI decoder. */
export function parseImsiInput(input: string, opts: ImsiOptions = {}): ImsiInput {
  if (looksLikeRawEfImsi(input)) {
    const ef = decodeEfImsi(input);
    return { kind: "raw", ef, imsi: parseImsi(ef.imsi, opts) };
  }
  return { kind: "plain", imsi: parseImsi(input, opts) };
}
