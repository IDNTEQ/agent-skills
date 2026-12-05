/**
 * eUICC EID parser — GSMA SGP.02 / SGP.22 / SGP.29.
 *
 * The EID is the 32-digit identifier of the eUICC chip (as opposed to the
 * ICCID, which identifies a profile). Both usually begin with "89", which is
 * the named source of EID-vs-ICCID confusion this tool exists to clear up.
 *
 * Check digits: the last TWO digits, ISO/IEC 7064 MOD 97-10 (GSMA SGP.29 §10,
 * as also implemented by Osmocom pySim): the 32 digits read as a decimal
 * integer leave remainder 1 when divided by 97. This is NOT a Luhn digit.
 */

export interface EidSegments {
  /** Digits 1–2 — "89" on E.118-based EIDs; empty when the EID does not start with 89. */
  mii: string;
  /** Digits 3–5 — country code of the eUICC manufacturer (89-prefixed EIDs only). */
  countryCode: string;
  /** Digits 6–8 — issuer (EUM) identifier (89-prefixed EIDs only). */
  eumId: string;
  /**
   * Manufacturer-specific digits up to the check digits (digits 9–30 on an
   * 89-prefixed EID, digits 1–30 otherwise). Not split further: the inner
   * layout is defined by the manufacturer.
   */
  eumSpecific: string;
  /** Digits 31–32 — the two MOD 97-10 check digits. */
  checkDigits: string;
}

export interface EidResult {
  eid: string;
  length: number;
  segments: EidSegments;
  /** True when the EID is 32 digits and (EID mod 97) = 1. */
  checkValid: boolean;
  /** The two check digits the first 30 digits call for ("??" if not 32 digits). */
  computedCheckDigits: string;
  warnings: string[];
  notes: string[];
}

/** Two MOD 97-10 check digits for the first 30 digits of an EID. */
export function eidCheckDigits(first30: string): string {
  if (!/^\d{30}$/.test(first30)) {
    throw new Error("EID check digits are computed over exactly 30 digits.");
  }
  const check = 98n - (BigInt(first30 + "00") % 97n);
  return check.toString().padStart(2, "0");
}

/** True when a 32-digit EID satisfies (EID mod 97) = 1. */
export function eidCheckValid(eid: string): boolean {
  return /^\d{32}$/.test(eid) && BigInt(eid) % 97n === 1n;
}

/** `eidCheckValid` that also accepts the EID in spaced groups. */
export function isValidEid(eid: string): boolean {
  return eidCheckValid(eid.replace(/[\s-]/g, ""));
}

/** Append the two MOD 97-10 check digits to the first 30 digits of an EID. */
export function buildEid(first30: string): string {
  return first30 + eidCheckDigits(first30);
}

/**
 * Parse an EID. Whitespace and `-` separators are ignored; any other non-digit
 * character is rejected with an error.
 */
export function parseEid(raw: string): EidResult {
  const warnings: string[] = [];
  const notes: string[] = [];
  const eid = raw.replace(/[\s-]/g, "");

  if (eid.length === 0) throw new Error("No digits found in input.");
  if (!/^\d+$/.test(eid)) {
    throw new Error("An EID contains decimal digits only; the input has other characters.");
  }
  if (eid.length !== 32) {
    warnings.push(`EID is ${eid.length} digits; a GSMA EID is exactly 32 digits.`);
  }

  const is32 = eid.length === 32;
  const checkDigits = is32 ? eid.slice(30, 32) : "";
  const computedCheckDigits = is32 ? eidCheckDigits(eid.slice(0, 30)) : "??";
  const checkValid = eidCheckValid(eid);
  if (is32 && !checkValid) {
    warnings.push(
      `Check digits failed. Given "${checkDigits}", expected "${computedCheckDigits}" (GSMA SGP.29: EID mod 97 must be 1).`
    );
  }

  const body = is32 ? eid.slice(0, 30) : eid;
  const startsWith89 = eid.startsWith("89");
  if (!startsWith89) {
    notes.push(
      `This EID begins with "${eid.slice(0, 2)}", not "89" (SGP.29 allows other prefixes), so no country or issuer fields are shown.`
    );
  }


  return {
    eid,
    length: eid.length,
    segments: {
      mii: startsWith89 ? "89" : "",
      countryCode: startsWith89 ? body.slice(2, 5) : "",
      eumId: startsWith89 ? body.slice(5, 8) : "",
      eumSpecific: startsWith89 ? body.slice(8) : body,
      checkDigits,
    },
    checkValid,
    computedCheckDigits,
    warnings,
    notes,
  };
}
