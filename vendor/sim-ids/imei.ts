/**
 * IMEI and IMEISV: 3GPP TS 23.003 §6.2 and Annex B.
 *
 * IMEI   = TAC (8 digits) + SNR (6) + CD (1)  = 15 digits
 * IMEISV = TAC (8 digits) + SNR (6) + SVN (2) = 16 digits
 *
 * The check digit (CD) is the Luhn digit over TAC + SNR (Annex B). It is not
 * transmitted: where the IMEI is sent over the air the last digit is a spare
 * digit set to 0 (§6.2.1). The IMEISV has no check digit.
 */

import { luhnCheckDigit } from "./luhn.js";

export interface ImeiResult {
  kind: "imei" | "imeisv";
  /** The digits as given (separators removed). */
  digits: string;
  /** Type Allocation Code, 8 digits (issued by the GSMA, §6.3). */
  tac: string;
  /** Serial number, 6 digits. */
  snr: string;
  /** IMEI only: the trailing digit as given ("" when 14 digits were given). */
  checkDigit: string;
  /** IMEISV only: Software Version Number, 2 digits. */
  svn?: string;
  /** IMEI: the given check digit is the Luhn digit. IMEISV and 14-digit input: false. */
  checkValid: boolean;
  /** The Luhn check digit for TAC + SNR. */
  computedCheckDigit: string;
  /** The 15-digit IMEI with the computed check digit. */
  imei: string;
  warnings: string[];
  notes: string[];
}

/** Luhn check digit for the 14 digits TAC + SNR (TS 23.003 Annex B). */
export function imeiCheckDigit(tacSnr: string): string {
  if (!/^\d{14}$/.test(tacSnr)) {
    throw new Error("The IMEI check digit is computed over exactly 14 digits (TAC + SNR).");
  }
  return String(luhnCheckDigit(tacSnr));
}

/** True for a 15-digit IMEI whose last digit is the Luhn check digit. Spaces and `-` are ignored. */
export function isValidImei(imei: string): boolean {
  const d = imei.replace(/[\s-]/g, "");
  return /^\d{15}$/.test(d) && imeiCheckDigit(d.slice(0, 14)) === d[14];
}

/** Build a 15-digit IMEI from an 8-digit TAC and a 6-digit serial number. */
export function buildImei(tac: string, snr: string): string {
  if (!/^\d{8}$/.test(tac)) throw new Error("A TAC has exactly 8 digits.");
  if (!/^\d{6}$/.test(snr)) throw new Error("An IMEI serial number (SNR) has exactly 6 digits.");
  return tac + snr + imeiCheckDigit(tac + snr);
}

/** IMEI (14 or 15 digits) + 2-digit SVN → 16-digit IMEISV. The check digit is dropped. */
export function imeiToImeisv(imei: string, svn: string): string {
  const d = imei.replace(/[\s-]/g, "");
  if (!/^\d{14,15}$/.test(d)) throw new Error("An IMEI has 15 digits (14 without the check digit).");
  if (!/^\d{2}$/.test(svn)) throw new Error("An SVN has exactly 2 digits.");
  return d.slice(0, 14) + svn;
}

/** 16-digit IMEISV → 15-digit IMEI: the SVN is replaced by the computed check digit. */
export function imeisvToImei(imeisv: string): string {
  const d = imeisv.replace(/[\s-]/g, "");
  if (!/^\d{16}$/.test(d)) throw new Error("An IMEISV has exactly 16 digits.");
  return d.slice(0, 14) + imeiCheckDigit(d.slice(0, 14));
}

/**
 * Parse an IMEI (15 digits, or 14 without the check digit) or an IMEISV
 * (16 digits). Whitespace and `-` `/` `.` separators are ignored; any other
 * character, or another length, is rejected with an error.
 */
export function parseImei(raw: string): ImeiResult {
  const digits = raw.replace(/[\s./-]/g, "");
  if (digits.length === 0) throw new Error("No digits found in input.");
  if (!/^\d+$/.test(digits)) {
    throw new Error("An IMEI contains decimal digits only; the input has other characters.");
  }
  if (digits.length < 14 || digits.length > 16) {
    throw new Error(
      `${digits.length} digits. An IMEI has 15 (14 without the check digit) and an IMEISV 16 (3GPP TS 23.003 §6.2).`
    );
  }

  const warnings: string[] = [];
  const notes: string[] = [];
  const tac = digits.slice(0, 8);
  const snr = digits.slice(8, 14);
  const computedCheckDigit = imeiCheckDigit(tac + snr);
  const imei = tac + snr + computedCheckDigit;

  if (digits.length === 16) {
    const svn = digits.slice(14);
    if (svn === "99") warnings.push("SVN 99 is reserved for future use (3GPP TS 23.003 §6.3).");
    notes.push("An IMEISV has a 2-digit software version instead of the check digit.");
    return { kind: "imeisv", digits, tac, snr, checkDigit: "", svn, checkValid: false, computedCheckDigit, imei, warnings, notes };
  }

  const checkDigit = digits.length === 15 ? digits[14] : "";
  const checkValid = checkDigit === computedCheckDigit;
  if (digits.length === 14) {
    notes.push(`14 digits: no check digit given. It is ${computedCheckDigit}.`);
  } else if (!checkValid) {
    if (checkDigit === "0") {
      notes.push(
        `The last digit is 0, not the check digit ${computedCheckDigit}: an IMEI sent over the air has a spare digit 0 there (3GPP TS 23.003 §6.2.1).`
      );
    } else {
      warnings.push(`Check digit failed. Given "${checkDigit}", expected "${computedCheckDigit}".`);
    }
  }
  return { kind: "imei", digits, tac, snr, checkDigit, checkValid, computedCheckDigit, imei, warnings, notes };
}
