/**
 * Luhn (ISO/IEC 7812) checksum — used by the ICCID (ITU-T E.118). The EID does
 * NOT use Luhn: it carries two MOD 97-10 check digits (see eid.ts).
 */

/** Sum used by the Luhn algorithm over a digit string (no check digit assumed). */
function luhnSum(digits: string): number {
  let sum = 0;
  // Double every second digit counting from the RIGHTMOST digit.
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) throw new Error("Luhn input must be digits only.");
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum;
}

/**
 * Compute the Luhn check digit for a payload that does NOT yet include one.
 * (The check digit is chosen so the full number's Luhn sum is a multiple of 10.)
 */
export function luhnCheckDigit(payload: string): number {
  // The payload becomes the high-order digits; a 0 placeholder sits in the
  // check position, which is an EVEN position from the right → not doubled.
  const sum = luhnSum(payload + "0");
  return (10 - (sum % 10)) % 10;
}

/** Validate a full number (payload + trailing check digit). */
export function luhnValidate(full: string): boolean {
  if (!/^\d+$/.test(full) || full.length < 2) return false;
  return luhnSum(full) % 10 === 0;
}

/** Append the correct Luhn check digit to a payload. */
export function luhnAppend(payload: string): string {
  return payload + String(luhnCheckDigit(payload));
}
