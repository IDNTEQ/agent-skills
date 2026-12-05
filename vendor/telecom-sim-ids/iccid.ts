/**
 * ICCID parser and generator: ITU-T E.118.
 *
 * An ICCID is the Integrated Circuit Card Identifier printed on a SIM. It is
 * stored on the card in EF_ICCID (2FE2) as swapped-nibble BCD (ETSI TS 102 221
 * §13.2), the most common source of confusion, so this module gives both the
 * printed form and the on-card form.
 */

import { luhnCheckDigit, luhnValidate } from "./luhn.js";
import { bcdSwapToDigits, digitsToBcdSwap, nibbleSwap, normalizeHex } from "./hex.js";
import { lookupOperator, matchDialingCode, type NumberingData } from "./numbering.js";

/** EF_ICCID is a fixed 10-byte transparent file (ETSI TS 102 221 §13.2). */
export const EF_ICCID_BYTES = 10;

/**
 * One way to read the digits after 89 as a country.
 * - "e164": an ITU-T E.164 country code, as E.118 specifies.
 * - "nanp-padded": country code 1 written as "01" (common on US-issued cards).
 * - "mcc": a North American MCC (302 Canada, 310–316 US) written where the
 *   country code belongs; the next three digits are then often the MNC.
 */
export interface IccidCountryReading {
  scheme: "e164" | "nanp-padded" | "mcc";
  /** The digits as they appear in the ICCID. */
  code: string;
  country: string;
  /** For "mcc" and "nanp-padded": the operator whose MNC matches the next three digits, if any. */
  operator?: string;
  /** The MCC-MNC that matched, e.g. "302-720". */
  mccMnc?: string;
}

export interface IccidSegments {
  mii: string; // Major Industry Identifier (89 = telecom)
  /** The country code used for the segment split: the first reading's code, or "". */
  countryCode: string;
  countryName?: string;
  /** Every plausible country reading; two when the layout is ambiguous. */
  countryReadings: IccidCountryReading[];
  issuerAccount: string; // issuer identifier + individual account (issuer-assigned split)
  checkDigit: string; // trailing Luhn check digit
}

export interface IccidResult {
  /** Normalized printed ICCID (digits only, F padding removed). */
  iccid: string;
  /** Length in digits (excluding any padding). */
  length: number;
  /** True when the input was read as raw EF_ICCID bytes rather than printed digits. */
  fromBcd: boolean;
  segments: IccidSegments;
  /** Whether the payload+checkdigit passes Luhn. */
  luhnValid: boolean;
  /** The correct check digit for the payload (useful when validation fails). */
  computedCheckDigit: string;
  /** On-card EF_ICCID content: swapped-nibble BCD, F-padded to the 10-byte file. */
  onCardBcd: string;
  warnings: string[];
  notes: string[];
}

export interface IccidInputOptions {
  /**
   * Treat the input as raw EF_ICCID bytes no matter what it looks like. Use
   * this whenever the caller already knows the bytes came off the card.
   */
  forceRaw?: boolean;
  /** Country-code and operator data. Without it the country code is not split off (see `NumberingData`). */
  data?: NumberingData;
}

/** How `normalizeIccidInput` decided to read the input. */
export type IccidInputReading = "printed" | "raw-forced" | "raw-hex-letters" | "raw-89-heuristic";

/**
 * Accepts a printed ICCID or raw EF_ICCID hex; returns the printed digits.
 * Whitespace, `0x` prefixes and `: , _ -` separators are ignored; anything else
 * that is not a digit (or hex nibble) is rejected with an error.
 */
export function normalizeIccidInput(
  raw: string,
  opts: IccidInputOptions = {}
): { digits: string; fromBcd: boolean; reading: IccidInputReading } {
  const upper = normalizeHex(raw.trim());
  if (upper.length === 0) throw new Error("No digits found in input.");
  if (!/^[0-9A-F]+$/.test(upper)) {
    throw new Error(
      "Input contains characters that are not digits or hex nibbles."
    );
  }

  if (opts.forceRaw) {
    return { digits: bcdSwapToDigits(upper), fromBcd: true, reading: "raw-forced" };
  }

  // A hex letter other than trailing F padding can only be raw EF_ICCID BCD.
  const withoutTrailingF = upper.replace(/F+$/g, "");
  if (/[A-F]/.test(withoutTrailingF)) {
    return { digits: bcdSwapToDigits(upper), fromBcd: true, reading: "raw-hex-letters" };
  }

  // Digits only (optionally F-padded). Raw EF_ICCID bytes of a 20-digit ICCID
  // contain no A–F nibble at all, so letters alone cannot decide. A telecom
  // ICCID starts with 89: if the digits as typed do not, but the nibble-swapped
  // form does, the input is raw card content.
  if (
    !withoutTrailingF.startsWith("89") &&
    upper.length % 2 === 0 &&
    nibbleSwap(upper).startsWith("89")
  ) {
    return { digits: bcdSwapToDigits(upper), fromBcd: true, reading: "raw-89-heuristic" };
  }

  return { digits: withoutTrailingF, fromBcd: false, reading: "printed" };
}

export function parseIccid(raw: string, opts: IccidInputOptions = {}): IccidResult {
  const warnings: string[] = [];
  const notes: string[] = [];

  const { digits, fromBcd, reading } = normalizeIccidInput(raw, opts);
  if (reading === "raw-89-heuristic") {
    notes.push(
      "Input read as raw EF_ICCID BCD: the digits do not start with 89, but the nibble-swapped form does."
    );
  } else if (fromBcd) {
    notes.push(
      "Input read as raw EF_ICCID BCD (swapped nibbles)."
    );
  }

  if (digits.length === 0) {
    throw new Error("No digits found in input.");
  }
  if (digits.length < 18 || digits.length > 20) {
    warnings.push(
      `ICCID length is ${digits.length} digits; 18–20 are expected.`
    );
  }

  const mii = digits.slice(0, 2);
  if (mii !== "89") {
    warnings.push(
      `MII is "${mii}", not "89" (telecom, ISO/IEC 7812), so this may not be an ICCID.`
    );
  }

  const checkDigit = digits.slice(-1);
  const payload = digits.slice(0, -1);
  const luhnValid = luhnValidate(digits);
  const computedCheckDigit = String(luhnCheckDigit(payload));
  if (!luhnValid) {
    warnings.push(
      `Luhn check failed. Given check digit "${checkDigit}", expected "${computedCheckDigit}".`
    );
  }

  const afterMii = digits.slice(2);
  const data = opts.data;
  const countryReadings = readCountry(afterMii, data);
  // Without E.164 data only the zero-padded "01" reading is certain (no E.164
  // code starts with 0); an MCC reading could also be a 2-digit country code.
  const primary = data ? countryReadings[0] : countryReadings.find((r) => r.scheme === "nanp-padded");
  const countryCode = primary?.code ?? "";
  const countryName = primary?.country;
  if (countryReadings.length > 1) {
    notes.push(
      `Two country readings: ${countryReadings.map((r) => `${r.code} = ${r.country}`).join(", or ")}. E.118 puts an E.164 country code after 89; some North American issuers put their MCC there. The IMSI's MCC settles it.`
    );
  } else if (primary?.scheme === "nanp-padded") {
    notes.push(
      "01 after 89 is country code 1 with a leading zero, common on US cards (no E.164 code starts with 0)."
    );
  } else if (!primary && data) {
    notes.push("The digits after 89 match no assigned E.164 country code.");
  }
  if (!data && !primary) {
    notes.push(
      "No numbering data given, so the 1–3 digit country code is not split off. Pass { data } for that."
    );
    const mccReading = countryReadings.find((r) => r.scheme === "mcc");
    if (mccReading) {
      notes.push(
        `${mccReading.code} after 89 may also be the MCC of ${mccReading.country}.`
      );
    }
  }

  const issuerAccount = digits.slice(2 + countryCode.length, -1);

  return {
    iccid: digits,
    length: digits.length,
    fromBcd,
    segments: {
      mii,
      countryCode,
      countryName,
      countryReadings,
      issuerAccount,
      checkDigit,
    },
    luhnValid,
    computedCheckDigit,
    onCardBcd: iccidToEfBcd(digits),
    warnings,
    notes,
  };
}

/** North American MCCs that issuers write in an ICCID's country-code position. */
const NA_MCCS = new Set(["302", "310", "311", "312", "313", "314", "315", "316"]);
const US_MCCS = ["310", "311", "312", "313", "314", "315", "316"];

/**
 * Every plausible country reading of the digits after 89, E.164 first:
 * - the longest E.164 country code that prefixes them;
 * - "01": country code 1, zero-padded (no E.164 code starts with 0);
 * - a North American MCC (302, 310–316), named with the operator whose
 *   3-digit MNC matches the next three digits when there is one.
 */
export function readCountry(afterMii: string, data?: NumberingData): IccidCountryReading[] {
  const out: IccidCountryReading[] = [];
  const cc = matchDialingCode(afterMii, data);
  if (cc) out.push({ scheme: "e164", code: cc.code, country: cc.country });

  if (afterMii.startsWith("01")) {
    const issuer = afterMii.slice(2, 5);
    const hit = US_MCCS.map((m) => ({ m, op: lookupOperator(m, issuer, data) })).find((x) => x.op);
    out.push({
      scheme: "nanp-padded",
      code: "01",
      country: "North America (country code 1)",
      ...(hit ? { operator: hit.op, mccMnc: `${hit.m}-${issuer}` } : {}),
    });
  }

  const mcc = afterMii.slice(0, 3);
  if (NA_MCCS.has(mcc)) {
    const info = data?.lookupMcc(mcc);
    const mnc = afterMii.slice(3, 6);
    const op = lookupOperator(mcc, mnc, data);
    out.push({
      scheme: "mcc",
      code: mcc,
      country: info?.country ?? (mcc === "302" ? "Canada" : "United States"),
      ...(op ? { operator: op, mccMnc: `${mcc}-${mnc}` } : {}),
    });
  }
  return out;
}

/**
 * Printed ICCID digits → EF_ICCID file content: swapped-nibble BCD, left
 * justified and padded with F to the fixed 10-byte file size. Numbers longer
 * than 20 digits do not fit the file and are encoded without padding.
 */
export function iccidToEfBcd(digits: string): string {
  return digits.length <= EF_ICCID_BYTES * 2
    ? digitsToBcdSwap(digits, EF_ICCID_BYTES)
    : digitsToBcdSwap(digits);
}

/**
 * EF_ICCID file content (swapped-nibble BCD, F padding) → printed ICCID digits.
 * The inverse of `iccidToEfBcd`. Throws on malformed BCD.
 */
export function efBcdToIccid(hex: string): string {
  return bcdSwapToDigits(hex);
}

/**
 * True for a printed ICCID that is 18–20 digits, starts with the telecom MII 89
 * and passes the Luhn check (ITU-T E.118). Spaces are ignored; nothing else is.
 */
export function isValidIccid(iccid: string): boolean {
  const d = iccid.replace(/\s/g, "");
  return /^89\d{16,18}$/.test(d) && luhnValidate(d);
}

export interface GenerateIccidOptions {
  /** Prefix without check digit, e.g. "8955" (89 + CC + issuer). */
  prefix: string;
  /** Total desired length INCLUDING the check digit (18–20). */
  length: number;
  /** Optional fixed body; random digits fill the remainder when absent. */
  fill?: string;
}

export interface GeneratedIccid {
  iccid: string;
  onCardBcd: string;
  checkDigit: string;
}

/**
 * Generate a Luhn-valid, synthetic ICCID from a prefix and a target length.
 * The prefix must be digits starting with the telecom MII 89; the result is a
 * test value, not an assigned issuer/account number.
 */
export function generateIccid(opts: GenerateIccidOptions): GeneratedIccid {
  const prefix = opts.prefix.replace(/\s/g, "");
  if (!/^\d+$/.test(prefix)) {
    throw new Error("Prefix must contain digits only.");
  }
  if (!prefix.startsWith("89")) {
    throw new Error(
      "Prefix must start with 89, the telecom MII. Without it the number is not an ICCID."
    );
  }
  const targetLen = opts.length;
  if (!Number.isInteger(targetLen) || targetLen < 18 || targetLen > 20) {
    throw new Error("ICCID length must be 18, 19 or 20 digits.");
  }
  if (prefix.length >= targetLen) {
    throw new Error("Prefix is longer than the requested ICCID length.");
  }
  const fill = (opts.fill ?? "").replace(/\s/g, "");
  if (fill && !/^\d+$/.test(fill)) {
    throw new Error("Fill must contain digits only.");
  }
  const bodyLen = targetLen - 1 - prefix.length; // reserve 1 for check digit
  let body = fill.slice(0, bodyLen);
  while (body.length < bodyLen) {
    body += Math.floor(Math.random() * 10).toString();
  }
  const payload = prefix + body;
  const check = String(luhnCheckDigit(payload));
  const iccid = payload + check;
  return {
    iccid,
    onCardBcd: iccidToEfBcd(iccid),
    checkDigit: check,
  };
}
