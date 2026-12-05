/**
 * MSISDN: an E.164 number (3GPP TS 23.003 §3.3, ITU-T E.164).
 *
 * Country code (CC, 1 to 3 digits) + national significant number (NDC + SN),
 * at most 15 digits in all. No country code starts with 0. Where the country
 * code ends needs the list of assigned codes: pass `{ data }` for that.
 */

import { matchDialingCode, type NumberingData } from "./numbering.js";

export interface MsisdnResult {
  /** The number as given, separators removed and without "+". */
  digits: string;
  /** "+" + digits. */
  e164: string;
  length: number;
  /** "" without data or when no assigned country code matches. */
  countryCode: string;
  country?: string;
  /** Digits after the country code ("" when no country code was split off). */
  nationalNumber: string;
  warnings: string[];
  notes: string[];
}

/** E.164 limits the international number to 15 digits. */
export const E164_MAX_DIGITS = 15;

/**
 * True for an international number in E.164 form: an optional leading "+",
 * then 1 to 15 digits not starting with 0. Spaces, `-`, `.` and brackets are
 * ignored. Whether the country code is assigned is not checked.
 */
export function isValidMsisdn(msisdn: string): boolean {
  return /^\+?[1-9]\d{0,14}$/.test(msisdn.replace(/[\s().-]/g, ""));
}

/**
 * Parse an MSISDN given in international form, with or without "+". Spaces,
 * `-`, `.` and brackets are ignored; any other character is rejected.
 */
export function parseMsisdn(raw: string, opts: { data?: NumberingData } = {}): MsisdnResult {
  const compact = raw.trim().replace(/[\s().-]/g, "");
  const digits = compact.replace(/^\+/, "");
  if (digits.length === 0) throw new Error("No digits found in input.");
  if (!/^\d+$/.test(digits)) {
    throw new Error("An MSISDN contains decimal digits only, after an optional leading +.");
  }

  const warnings: string[] = [];
  const notes: string[] = [];
  if (digits.length > E164_MAX_DIGITS) {
    warnings.push(`${digits.length} digits; an E.164 number has at most ${E164_MAX_DIGITS}.`);
  }
  if (/^0+$/.test(digits) && digits.length === 15) {
    notes.push("Fifteen zeros is the dummy MSISDN used when no MSISDN is available (3GPP TS 23.003 §3.3).");
  } else if (digits.startsWith("0")) {
    warnings.push(
      "Starts with 0, which no country code does: a national number or an international prefix (00, 011)?"
    );
  }

  const cc = digits.startsWith("0") ? undefined : matchDialingCode(digits, opts.data);
  if (!opts.data) {
    notes.push("No numbering data given, so the 1–3 digit country code is not split off. Pass { data } for that.");
  } else if (!cc && !digits.startsWith("0")) {
    warnings.push("The number starts with no assigned E.164 country code.");
  }

  return {
    digits,
    e164: "+" + digits,
    length: digits.length,
    countryCode: cc?.code ?? "",
    country: cc?.country,
    nationalNumber: cc ? digits.slice(cc.code.length) : "",
    warnings,
    notes,
  };
}
